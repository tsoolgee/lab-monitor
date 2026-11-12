"use strict";
// Admin panel (T-07). Plain JS, no external libraries (CSP: 'self' only).
// Talks to /api/v1/admin/* — see internal/server/httpapi/admin_routes.go.

const API = "/api/v1/admin/";
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
let csrf = "", me = null, perms = new Set();
let state = { stations: [], sessions: [], users: [], groups: [], policies: [], selected: new Set(), auditBefore: 0 };

// ---------- helpers ----------
function esc(v) {
  return String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function h(html) { const t = document.createElement("template"); t.innerHTML = html.trim(); return t.content.firstElementChild; }
const pad = n => String(n).padStart(2, "0");
function fmtTime(ts) {
  if (!ts) return "—";
  const d = new Date(ts * 1000);
  return `${pad(d.getDate())}/${pad(d.getMonth() + 1)} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}
function fmtDur(sec) {
  if (sec == null) return "—";
  sec = Math.max(0, Math.floor(sec));
  const hh = Math.floor(sec / 3600), mm = Math.floor(sec % 3600 / 60);
  return hh ? `${hh}:${pad(mm)} ש'` : `${mm} דק'`;
}
const fmtMoney = ag => (ag / 100).toFixed(2) + " ₪";
function ago(ts) {
  if (!ts) return "אף פעם";
  const s = Math.floor(Date.now() / 1000) - ts;
  if (s < 60) return `לפני ${s} שנ'`;
  if (s < 3600) return `לפני ${Math.floor(s / 60)} דק'`;
  return fmtTime(ts);
}
function uuid() { return crypto.randomUUID ? crypto.randomUUID() : String(Date.now()) + Math.random(); }

const ERRORS = {
  bad_credentials: "שם משתמש או סיסמה שגויים", locked: "החשבון נעול זמנית אחרי ניסיונות שגויים",
  ip_not_allowed: "כניסה מהכתובת הזו אינה מורשית", bad_code: "קוד שגוי", login_expired: "הכניסה פגה, התחל מחדש",
  rate_limited: "יותר מדי ניסיונות, נסה שוב בעוד כמה דקות", not_logged_in: "צריך להתחבר", session_expired: "פג תוקף ההתחברות",
  forbidden: "אין לך הרשאה לפעולה הזו", csrf: "פג תוקף הדף, רענן", conflict: "כבר קיים", not_found: "לא נמצא",
  insufficient_balance: "אין מספיק יתרה", bad_national_id: "ת.ז. לא תקינה", bad_station_id: "מזהה עמדה: אותיות באנגלית, ספרות, - ו-_ (עד 32)",
  password_too_short: "הסיסמה קצרה מדי", bad_policy: "המדיניות לא תקינה", bad_command: "פקודה לא מוכרת",
  last_superadmin: "חייב להישאר לפחות מנהל-על פעיל אחד", idem_key_required: "שגיאה פנימית (מפתח)", bad_setting: "ערך לא תקין",
  bad_target: "יעד שיוך לא תקין", internal: "שגיאה בשרת", bad_request: "בקשה לא תקינה",
};
const errText = c => ERRORS[c] || c || "שגיאה";

class ApiError extends Error { constructor(code, status) { super(errText(code)); this.code = code; this.status = status; } }

async function api(method, path, body) {
  const opt = { method, headers: {}, credentials: "same-origin" };
  if (method !== "GET") opt.headers["X-CSRF-Token"] = csrf;
  if (body !== undefined) { opt.headers["Content-Type"] = "application/json"; opt.body = JSON.stringify(body); }
  const r = await fetch(API + path, opt);
  let data = null;
  try { data = await r.json(); } catch { /* empty */ }
  if (!r.ok) {
    const code = data && data.code;
    if (r.status === 401 && path !== "login" && path !== "login/totp") showLogin();
    throw new ApiError(code, r.status);
  }
  return data;
}

function toast(msg, err) {
  const t = $("#toast");
  t.textContent = msg; t.className = "toast" + (err ? " err" : "");
  clearTimeout(toast.t); toast.t = setTimeout(() => t.classList.add("hidden"), err ? 5000 : 2500);
}
async function run(fn, okMsg) {
  try { const r = await fn(); if (okMsg) toast(okMsg); return r; }
  catch (e) { toast(e.message, true); throw e; }
}
const can = p => perms.has(p);

function table(cols, rows, empty = "אין נתונים") {
  if (!rows || !rows.length) return `<p class="muted">${empty}</p>`;
  return `<div class="tablewrap"><table><thead><tr>${cols.map(c => `<th>${c[0]}</th>`).join("")}</tr></thead><tbody>` +
    rows.map(r => `<tr>${cols.map(c => `<td>${c[1](r)}</td>`).join("")}</tr>`).join("") + "</tbody></table></div>";
}

// dialog: fields = [{name,label,type,value,options,required,min,placeholder,hint}]
function dialog(title, fields, onOk, okText = "אישור") {
  const dlg = $("#dlg");
  $("#dlg-title").textContent = title;
  $("#dlg-error").textContent = "";
  $("#dlg-ok").textContent = okText;
  const body = $("#dlg-body");
  body.innerHTML = fields.map(f => {
    if (f.html) return f.html;
    const req = f.required ? "required" : "";
    const v = f.value ?? "";
    let input;
    if (f.type === "select") input = `<select name="${f.name}">${f.options.map(o => `<option value="${esc(o[0])}" ${String(o[0]) === String(v) ? "selected" : ""}>${esc(o[1])}</option>`).join("")}</select>`;
    else if (f.type === "textarea") input = `<textarea name="${f.name}" dir="ltr" ${req}>${esc(v)}</textarea>`;
    else if (f.type === "checkbox") return `<label class="check"><input type="checkbox" name="${f.name}" ${v ? "checked" : ""}> ${esc(f.label)}</label>`;
    else input = `<input name="${f.name}" type="${f.type || "text"}" value="${esc(v)}" ${req} ${f.min != null ? `min="${f.min}"` : ""} ${f.step ? `step="${f.step}"` : ""} placeholder="${esc(f.placeholder || "")}" ${f.ltr ? 'dir="ltr"' : ""} autocomplete="off">`;
    return `<label>${esc(f.label)}${input}${f.hint ? `<span class="muted small">${esc(f.hint)}</span>` : ""}</label>`;
  }).join("");
  const form = $("#dlg-form");
  $("#dlg-cancel").onclick = () => dlg.close();
  form.onsubmit = async ev => {
    ev.preventDefault();
    const vals = {};
    for (const el of form.elements) if (el.name) vals[el.name] = el.type === "checkbox" ? el.checked : el.value;
    try { await onOk(vals); dlg.close(); }
    catch (e) { $("#dlg-error").textContent = e.message; }
  };
  dlg.showModal();
  const first = $("input,select,textarea", body); if (first) first.focus();
}

// ---------- login ----------
let pending = "";
function showLogin() {
  $("#app").classList.add("hidden");
  $("#login").classList.remove("hidden");
  $("#login-step-pw").classList.remove("hidden");
  $("#login-step-totp").classList.add("hidden");
  $("#login-step-enroll").classList.add("hidden");
  pending = "";
  if (events) { events.close(); events = null; }
}
$("#login-form").addEventListener("submit", async ev => {
  ev.preventDefault();
  const f = ev.target; $("#login-error").textContent = "";
  try {
    let r;
    if (!pending) {
      r = await api("POST", "login", { username: f.username.value, password: f.password.value });
      if (r.next !== "done") {
        pending = r.pending;
        $("#login-step-pw").classList.add("hidden");
        $("#login-step-totp").classList.remove("hidden");
        if (r.next === "enroll_totp") {
          $("#enroll-secret").textContent = r.secret.match(/.{1,4}/g).join(" ");
          $("#login-step-enroll").classList.remove("hidden");
        }
        f.code.value = ""; f.code.focus();
        return;
      }
    } else {
      r = await api("POST", "login/totp", { pending, code: f.code.value.trim() });
    }
    f.password.value = "";
    csrf = r.csrf;
    await start();
  } catch (e) {
    $("#login-error").textContent = e.message;
    if (e.code === "login_expired") showLogin();
  }
});

$("#btn-logout").onclick = async () => { try { await api("POST", "logout"); } catch { } showLogin(); };
$("#btn-mypw").onclick = () => dialog("החלפת סיסמה", [
  { name: "old", label: "סיסמה נוכחית", type: "password", required: true },
  { name: "new", label: "סיסמה חדשה (10 תווים לפחות)", type: "password", required: true },
], async v => { await api("POST", "me/password", { old: v.old, new: v.new }); toast("הסיסמה הוחלפה, יש להתחבר מחדש"); showLogin(); });

$("#btn-my2fa").onclick = () => {
  const off = !!(me && me.totp_off);
  dialog("אימות דו-שלבי לחשבון שלי", [
    { html: off ? `<p>האימות הדו-שלבי <b>כבוי</b> בחשבון שלך: נכנסים רק בסיסמה.</p><p class="muted small">הפעלה מחדש: בכניסה הבאה תסרקו קוד חדש באפליקציית האימות.</p>`
      : `<p>האימות הדו-שלבי <b>פעיל</b>: בכל כניסה צריך קוד מאפליקציית האימות.</p><p class="muted small">כיבוי מוריד את ההגנה אם הסיסמה תדלוף. השינוי נרשם ביומן.</p>` },
    { name: "password", label: "הסיסמה שלך (לאישור)", type: "password", required: true },
  ], async v => {
    await api("POST", "me/2fa", { enabled: off, password: v.password });
    me.totp_off = !off;
    toast(off ? "האימות הופעל. בכניסה הבאה תגדירו את האפליקציה מחדש" : "האימות הדו-שלבי כובה לחשבון שלך");
    if (can("admins") && loaders.admins) loaders.admins().catch(() => { });
  }, off ? "הפעלה" : "כיבוי");
};

async function start() {
  me = await api("GET", "me");
  csrf = me.csrf; perms = new Set(me.perms);
  $("#who").textContent = `${me.username} · ${ROLE[me.role] || me.role}`;
  $$("[data-perm]").forEach(el => el.classList.toggle("hidden", !can(el.dataset.perm)));
  $("#login").classList.add("hidden");
  $("#app").classList.remove("hidden");
  connectEvents();
  showTab(location.hash.slice(1) || "overview");
}

// ---------- tabs ----------
const loaders = {};
function showTab(name) {
  if (!loaders[name]) name = "overview";
  // pages that hold switches / settings of their topic load them as well
  if ($(`#tab-${name} [data-featgroup], #tab-${name} [data-setgroup]`) && name !== "settings" && !loaders[name].withSettings) {
    const own = loaders[name];
    loaders[name] = Object.assign(async () => { await Promise.all([own(), loaders.settings()]); }, { withSettings: true });
  }
  $$(".tab").forEach(b => b.classList.toggle("active", b.dataset.tab === name));
  $$(".tabpane").forEach(p => p.classList.toggle("hidden", p.id !== "tab-" + name));
  history.replaceState(null, "", "#" + name);
  loaders[name]().catch(e => toast(e.message, true));
}
$$(".tab").forEach(b => b.onclick = () => { document.body.classList.remove("navopen"); showTab(b.dataset.tab); });
$("#btn-nav").onclick = () => document.body.classList.toggle("navopen");

// ---------- live events ----------
let events = null, refreshTimer = null;
// which page follows which live events (the server pushes them; no refresh needed)
const LIVE_PAGES = {
  home: ["station", "session", "alert", "chat"], overview: ["station", "session", "command", "alert"],
  alerts: ["alert"], requests: ["chat"], users: ["session"], stations: ["station"], updates: ["station"],
  activity: ["session", "command", "station"],
};
let liveKinds = new Set();
function liveChatToast(e) {
  const t = $("#toast");
  t.innerHTML = `💬 הודעה חדשה מעמדה ${esc(e.station_id)}: ${esc((e.detail || "").slice(0, 80))} <button class="link" data-gochat>פתיחה</button>`;
  t.className = "toast";
  $("[data-gochat]", t).onclick = () => { t.classList.add("hidden"); showTab("requests"); };
  clearTimeout(t._h); t._h = setTimeout(() => t.classList.add("hidden"), 12000);
}
function connectEvents() {
  if (events) events.close();
  events = new EventSource(API + "events");
  events.onopen = () => $("#live").classList.add("on");
  events.onerror = () => $("#live").classList.remove("on");
  events.onmessage = m => {
    let e; try { e = JSON.parse(m.data); } catch { return; }
    if (e.kind === "alert") toast(`התראה מעמדה ${e.station_id}: ${ALERT[e.detail] || e.detail}`, true);
    if (e.kind === "chat") {
      if (chatOpen && chatOpen.station === e.station_id) chatOpen.reload();
      if (window.userChatOpen) window.userChatOpen.reload(); // a request window that is open
      if (!(chatOpen && chatOpen.station === e.station_id) && !window.userChatOpen) liveChatToast(e);
    }
    // everything on the screen follows: the page shown, the counters in the menu
    liveKinds.add(e.kind);
    clearTimeout(refreshTimer);
    refreshTimer = setTimeout(() => {
      const kinds = liveKinds; liveKinds = new Set();
      const t = location.hash.slice(1) || "overview";
      const pages = LIVE_PAGES[t];
      if (pages && [...kinds].some(k => pages.includes(k)) && loaders[t] && !document.querySelector("#dlg[open]")) loaders[t]().catch(() => { });
      if (kinds.has("alert")) refreshAlertCount();
      if (kinds.has("chat") && typeof refreshRequests === "function") refreshRequests();
    }, 500);
  };
}

// ---------- labels ----------
const ROLE = { SuperAdmin: "מנהל-על", Operator: "מפעיל", Support: "תמיכה", ReadOnly: "צפייה בלבד" };
const STATUS = { Online: "מחובר", Degraded: "לא יציב", Offline: "מנותק", Provisioning: "ממתין לרישום", Maintenance: "תחזוקה", Quarantined: "בהסגר", Revoked: "בוטל" };
const CMD = { LockInput: "נעילת עכבר ומקלדת", LockStation: "נעילה", UnlockStation: "שחרור נעילה", ForceLogoff: "ניתוק משתמש", RebootHost: "הפעלה מחדש", ShutdownHost: "כיבוי",
  SyncPolicy: "סנכרון מדיניות", UpdateAgent: "עדכון", EnterMaintenance: "מצב תחזוקה", ExitMaintenance: "סיום תחזוקה", Screenshot: "צילום מסך",
  SendMessage: "הודעה", CollectDiagnostics: "איסוף אבחון", RunScript: "PowerShell", RevokeCredentials: "ביטול הרשאות", StartRemoteSession: "שליטה מרחוק", StopRemoteSession: "סיום שליטה" };
const CMD_STATUS = { queued: "בתור", sent: "נשלח", ack: "התקבל", running: "בביצוע", success: "הצליח", failed: "נכשל", expired: "פג תוקף" };
const END = { logout: "יציאה", time_expired: "נגמר הזמן", closing_hours: "שעות סגירה", admin_forced: "נותק ע\"י מנהל", station_offline: "העמדה התנתקה", crash: "קריסה", policy_violation: "הפרת מדיניות", replaced: "התחבר בעמדה אחרת" };
const ALERT = { admin_tools_closed: "כלי ניהול שנשארו פתוחים נסגרו בסוף התחזוקה", proxy_tampered: "ניסיון לבטל את הפרוקסי — הוחזר אוטומטית", firewall_tampered: "שינוי בחומת האש של העמדה — הוחזר אוטומטית", network_loss_reboot: "העמדה אותחלה כי לא היה חיבור לשרת", station_reenrolled: "העמדה הותקנה מחדש", secure_boot_off: "Secure Boot כבוי — אפשר לאתחל מערכת אחרת", secure_boot_unknown: "לא ידוע אם Secure Boot פעיל", boot_hardening_failed: "חסימת סביבת השחזור נכשלה",
  kiosk_exit: "יציאה מהקיוסק (F8)", exit_failed: "ניסיון יציאה עם סיסמה שגויה", shell_down: "ה-Shell נסגר", quarantine: "העמדה הועברה להסגר",
  policy_rejected: "מדיניות נדחתה", command_rejected: "פקודה נדחתה", update_hash_mismatch: "עדכון עם hash שגוי", integrity: "בדיקת שלמות נכשלה", heartbeat_replay: "דופק כפול/ישן", clock_drift: "שעון לא מסונכרן", exit_password_changed_locally: "סיסמת יציאה שונתה בעמדה",
  ack_unknown_command: "אישור לפקודה לא מוכרת" };
const FEATURE = {
  time_billing: ["חיוב זמן", "מוריד מיתרת הזמן של המשתמש בזמן שימוש"],
  credit_billing: ["חיוב קרדיט", "מוריד מהקרדיט לפי מחיר לדקה"],
  quotas: ["מכסות", "מגבלה יומית / שבועית / חודשית / כוללת לכל משתמש"],
  lobby: ["אזור אישי", "אחרי הזנת הפרטים, לפני הכניסה למחשב"],
  lobby_counts_time: ["הזמן באזור האישי נספר", ""],
  screenshots: ["צילומי מסך", "צילום תקופתי של מסך העמדה"],
  proxy: ["גלישה דרך רשימה לבנה", "כבוי = אין אינטרנט בכלל (לעולם לא פתוח)"],
  remote_control: ["שליטה מרחוק", ""],
  app_control: ["אכיפת תוכנות", "רק תוכנות מאושרות רצות"],
  office_macros: ["מאקרו ב-Office", "כבוי = מאקרו לא רץ ב-Word, Excel, PowerPoint ו-Access של משתמש הקיוסק (קוד בתוך מסמך יכול להוריד קבצים מכל אתר ולהריץ קוד בתוך Office). אפשר לקבוע אחרת לעמדה, לקבוצה או למשתמש דרך מדיניות"],
  prevent_launch: ["חסימה מראש של Windows", "Windows עצמו מסרב להפעיל תוכנה שלא נמצאת ב-Windows, ב-Program Files או בקטלוג, עוד לפני שהיא עולה. רק למשתמש הקיוסק, ולא בזמן תחזוקה. מומלץ לנסות קודם בעמדה אחת"],
  offline_grace: ["המשך סשן כשאין שרת", "כבוי = נעילה מיד כשהשרת לא זמין"],
  station_id_on_lock: ["מזהה העמדה במסך הנעילה", ""],
  admin_2fa: ["אימות דו-שלבי למנהלים", "מומלץ מאוד להשאיר פעיל"],
  user_login_lockout: ["נעילת משתמש אחרי סיסמאות שגויות", ""],
  auto_lock_on_tamper: ["נעילה אוטומטית בחשד לחבלה", "כבוי = העמדה ננעלת רק כשנועלים אותה. דלוק = כשבדיקת שלמות מתחילה להיכשל העמדה ננעלת (פעם אחת, לא בכל חיבור מחדש)"],
  alerts: ["התראות במייל / Webhook", "הכתובות מוגדרות למטה"],
  remote_scripts: ["הרצת פקודות PowerShell", "מנהל-על יכול להריץ סקריפטים כ-SYSTEM בעמדות. כל סקריפט נשמר ביומן"],
  auto_update: ["עדכון אוטומטי לכל העמדות", "השרת בודק ב-GitHub כל חצי שעה ומוריד גרסה חדשה, ומעדכן עמדות פנויות אחת אחרי השנייה. אפשר לקבוע אחרת לכל עמדה בטבלה למטה. צריך טוקן"],
  server_auto_update: ["עדכון אוטומטי לשרת", "השרת מתקין גרסה חדשה על עצמו כשאין אף משתמש מחובר (או בלילה, 03:00-05:00). כבוי = רק בלחיצה על \"עדכון השרת\""],
};
const TEXT_SETTINGS = new Set(["timezone", "backup_dir", "backup_offsite_dir", "alert_email_to", "smtp_host", "smtp_user", "smtp_from", "alert_webhook", "panel_public_url", "login_title"]);
// Where each switch and setting appears (the page of its topic); the rest: "advanced".
const FEAT_PAGE = {
  time_billing: "limits", credit_billing: "limits", quotas: "limits", lobby: "limits", lobby_counts_time: "limits", user_login_lockout: "limits",
  app_control: "programs", prevent_launch: "programs", office_macros: "programs", proxy: "sites",
  screenshots: "kiosk", remote_control: "kiosk", offline_grace: "kiosk", station_id_on_lock: "kiosk", auto_lock_on_tamper: "kiosk", remote_scripts: "kiosk",
  admin_2fa: "admins", alerts: "server", auto_update: "updates", server_auto_update: "updates",
};
const SET_PAGE = {
  price_per_minute_agorot: "limits", concurrent_policy: "limits", lobby_max_sec: "limits", user_max_fails: "limits", user_lock_sec: "limits", week_starts_on: "limits",
  login_title: "kiosk", bar_mode: "kiosk", screenshot_every_sec: "kiosk", net_loss_reboot_sec: "kiosk", panel_public_url: "kiosk",
  timezone: "backup", backup_hour: "backup", backup_keep_days: "backup", backup_dir: "backup", backup_offsite_dir: "backup", disk_low_mb: "backup",
  alert_email_to: "alerts", smtp_host: "alerts", smtp_port: "alerts", smtp_user: "alerts", smtp_from: "alerts", alert_webhook: "alerts",
};
const SETTING = {
  panel_public_url: ["כתובת הלוח מבחוץ", "למשל https://admin-tifarto.tsoolgee.uk — מופיעה בתפריט המגש בעמדה כשהיא פתוחה לתחזוקה"],
  price_per_minute_agorot: ["מחיר לדקה (אגורות)", "לחיוב קרדיט"],
  heartbeat_sec: ["דופק כל (שניות)", ""],
  degraded_after_sec: ["לא יציב אחרי (שניות בלי דופק)", ""],
  offline_after_sec: ["מנותק אחרי (שניות בלי דופק)", "גם הסשן נסגר אז, לפי הדופק האחרון"],
  session_grace_sec: ["תוספת חיוב בניתוק (שניות)", ""],
  concurrent_policy: ["משתמש שכבר מחובר בעמדה אחרת", ""],
  login_title: ["כותרת מסך הכניסה בעמדות", "הטקסט הגדול במסך הכניסה (עד 80 תווים)"],
  bar_mode: ["הסרגל בזמן שימוש", "איך המשתמש יכול להזיז את הסרגל בעמדה. המיקום נשמר בעמדה גם למשתמש הבא"],
  lobby_max_sec: ["זמן מרבי באזור האישי (שניות)", "0 = ללא הגבלה. אפשר לקבוע אחרת לכל משתמש"],
  net_loss_reboot_sec: ["אתחול עמדה שאין לה חיבור לשרת אחרי (שניות)", "180 = שלוש דקות. 0 = לא לאתחל. מוגן מלולאה: לכל היותר 3 ביממה, ולא שוב עד שהחיבור חזר או עברה שעה"],
  policy_validity_sec: ["תוקף מדיניות בעמדה ללא שרת (שניות)", ""],
  user_max_fails: ["ניסיונות סיסמה עד נעילה", ""],
  user_lock_sec: ["משך נעילת משתמש (שניות)", ""],
  screenshot_every_sec: ["צילום מסך כל (שניות)", ""],
  retain_screenshots_days: ["שמירת צילומים (ימים)", ""],
  retain_logs_days: ["שמירת יומנים (ימים)", ""],
  week_starts_on: ["השבוע מתחיל ביום", ""],
  timezone: ["אזור זמן", ""],
  backup_hour: ["שעת הגיבוי הלילי (0-23, ‎-1 = כבוי)", ""],
  backup_keep_days: ["לשמור גיבויים (ימים)", ""],
  backup_dir: ["תיקיית גיבוי מקומית", "ריק = בתוך תיקיית הנתונים. עדיף כונן אחר"],
  backup_offsite_dir: ["תיקיית Drive לעותק מוצפן", "למשל G:\\My Drive\\KioskBackup (צריך Google Drive למחשב על השרת). ריק = בלי עותק"],
  alert_email_to: ["מייל להתראות", "אפשר כמה כתובות, מופרדות בפסיקים"],
  smtp_host: ["שרת SMTP", "לג'ימייל: smtp.gmail.com"],
  smtp_port: ["פורט SMTP", "587 (STARTTLS) או 465"],
  smtp_user: ["משתמש SMTP", ""],
  smtp_from: ["כתובת השולח", "ריק = משתמש ה-SMTP"],
  alert_webhook: ["כתובת Webhook להתראות", "נשלח POST עם subject ו-text. אפשר להפנות ל-Worker שמחייג בימות"],
  disk_low_mb: ["התראה כשהמקום בדיסק של השרת יורד מתחת ל- (MB)", ""],
};
const TARGET = { global: "כל העמדות", station_group: "קבוצת עמדות", station: "עמדה", group: "קבוצת משתמשים", user: "משתמש" };

// ---------- overview ----------
loaders.overview = async () => {
  const [o, cmds, users] = await Promise.all([api("GET", "overview"), api("GET", "commands"), api("GET", "users")]);
  if (!state.stationLatest) { try { const u = await api("GET", "updates"); state.serverVersion = u.server_version; state.stationLatest = u.station_latest; } catch { } }
  state.stations = o.stations; state.sessions = o.sessions || []; state.users = users; state.inputLocks = o.input_locks || {};
  const userName = id => (users.find(u => u.id === id) || {}).display_name || `#${id}`;
  const sessByStation = {};
  state.sessions.forEach(s => sessByStation[s.StationID] = s);
  const grid = $("#station-grid");
  grid.innerHTML = "";
  if (!o.stations.length) grid.innerHTML = `<p class="muted">אין עמדות עדיין. הוסף עמדה בלשונית "רישום עמדות".</p>`;
  for (const st of o.stations) {
    const s = sessByStation[st.StationID];
    const el = h(`<div class="st ${esc(st.Status)} ${state.selected.has(st.StationID) ? "sel" : ""}">
      <input type="checkbox" ${state.selected.has(st.StationID) ? "checked" : ""} aria-label="בחירה">
      <div class="id"><button class="link st-name" data-act title="פעילות העמדה">${esc(st.StationID)}</button></div>
      <div class="meta">${esc(st.DisplayName && st.DisplayName !== st.StationID ? st.DisplayName : "")} ${st.GroupName ? "· " + esc(st.GroupName) : ""}</div>
      <div class="meta ver">${st.ServiceVersion ? `גרסה <span class="ltr">${esc(st.ServiceVersion)}</span>${state.stationLatest && cmpVer(st.ServiceVersion, state.stationLatest) < 0 ? ' <span class="pill warning">צריכה עדכון</span>' : ""}` : "גרסה לא ידועה"}</div>
      <div><span class="pill ${esc(st.Status)}">${STATUS[st.Status] || esc(st.Status)}</span> <span class="meta" data-hb="${st.LastHeartbeat || 0}">${ago(st.LastHeartbeat)}</span></div>
      <div class="user">${s ? `${userTag(s.UserID, userName(s.UserID))} <span class="meta">${s.State === "lobby" ? "באזור האישי" : fmtDur(s.SecondsUsed)}</span>` : `<span class="meta">פנויה</span>`}</div>
      ${state.inputLocks[st.StationID] ? `<div class="lockline">🔒 עכבר ומקלדת נעולים ${lockText(state.inputLocks[st.StationID])}
        ${can("commands") ? `<button class="link" data-cardunlock>שחרור</button><button class="link" data-cardrelock>זמן אחר</button>` : ""}</div>` : ""}
      <div class="st-actions"><button class="link" data-hist>פעילות</button><button class="link" data-shots>צילומים</button><button class="link" data-chat>צ'אט</button>${can("remote_view") && st.connected ? `<button class="link" data-remote>מסך חי</button>` : ""}</div>
    </div>`);
    el.onclick = () => { toggleSel(st.StationID); loaders.overview(); };
    const sb = $("[data-shots]", el); if (sb) sb.onclick = e => { e.stopPropagation(); showShots(st.StationID); };
    $("[data-hist]", el).onclick = e => { e.stopPropagation(); showActivity(st.StationID); };
    $("[data-act]", el).onclick = e => { e.stopPropagation(); showActivity(st.StationID); };
    const rb = $("[data-remote]", el); if (rb) rb.onclick = e => { e.stopPropagation(); openRemote(st.StationID); };
    $("[data-chat]", el).onclick = e => { e.stopPropagation(); openChat(st.StationID); };
    const cu = $("[data-cardunlock]", el); if (cu) cu.onclick = e => { e.stopPropagation(); sendLockInput(st.StationID, 0).then(loaders.overview); };
    const cr = $("[data-cardrelock]", el); if (cr) cr.onclick = e => { e.stopPropagation(); lockInputDialog(st.StationID, m => sendLockInput(st.StationID, m).then(loaders.overview), true); };
    grid.append(el);
  }
  updateSelCount();
  $("#session-table").innerHTML = table([
    ["עמדה", s => stationTag(s.StationID)], ["משתמש", s => userTag(s.UserID, userName(s.UserID))],
    ["מצב", s => s.State === "lobby" ? "אזור אישי" : "בשימוש"], ["התחיל", s => fmtTime(s.StartedAt)],
    ["זמן שנוצל", s => fmtDur(s.SecondsUsed)], ["", s => can("commands") ? `<button class="link" data-end="${esc(s.SessionID)}">ניתוק</button>` : ""],
  ], state.sessions, "אין סשנים פתוחים");
  $$("[data-end]").forEach(b => b.onclick = () => run(() => api("POST", `sessions/${b.dataset.end}/end`), "הסשן נסגר").then(loaders.overview));
  $("#command-table").innerHTML = table([
    ["זמן", c => fmtTime(c.IssuedAt)], ["עמדה", c => stationTag(c.StationID)], ["פקודה", c => CMD[c.Type] || esc(c.Type)],
    ["מצב", c => `<span class="pill ${esc(c.Status)}">${CMD_STATUS[c.Status] || esc(c.Status)}</span>`], ["תוצאה", c => c.Result ? `<button class="link" data-cres="${esc(c.CommandID)}">${esc(c.Result.slice(0, 60))}${c.Result.length > 60 ? "…" : ""}</button>` : ""], ["על ידי", c => esc(c.IssuedBy)],
  ], (cmds || []).slice(0, 15), "אין פקודות");
  $$("[data-cres]").forEach(b => b.onclick = () => {
    const c = cmds.find(x => x.CommandID === b.dataset.cres);
    dialog(`${CMD[c.Type] || c.Type} — ${c.StationID}`, [{ html: `<pre class="code" dir="ltr">${esc(c.Result)}</pre>` }], async () => { }, "סגירה");
  });
  refreshAlertCount(o.alerts);
};
function toggleSel(id) { state.selected.has(id) ? state.selected.delete(id) : state.selected.add(id); }
function updateSelCount() {
  const n = state.selected.size;
  $("#sel-count").textContent = n ? `${n} נבחרו` : "בחר עמדות כדי לשלוח פקודה";
  $$("[data-cmd]").forEach(b => b.disabled = !n);
  $("#btn-sel-update").disabled = !n;
  $("#btn-sel-script").disabled = !n;
  $("#sel-all").checked = n > 0 && n === state.stations.length;
}
// update only the selected stations to the newest version downloaded to the server
$("#btn-sel-update").onclick = async () => {
  const ids = [...state.selected];
  const u = await run(() => api("GET", "updates"));
  const versions = (u.downloaded || []).slice().reverse();
  if (!versions.length) { toast("עוד לא הורדה גרסה לשרת — לשונית עדכונים", true); return; }
  dialog(`עדכון ${ids.length} עמדות`, [
    { name: "version", label: "לגרסה", type: "select", value: versions[0], options: versions.map(v => [v, v]) },
    { name: "now", label: "לעדכן מיד (העמדה מופעלת מחדש גם אם יש עליה משתמש)", type: "checkbox", value: false },
    { html: `<p class="muted small">בלי "מיד": כל עמדה מתעדכנת כשהיא עולה מחדש, בלי לנתק משתמשים. עמדות: ${esc(ids.join(", "))}</p>` },
  ], async v => {
    const r = await api("POST", "updates/deploy", { version: v.version, station_ids: ids, now: v.now });
    toast(`נשלח ל-${r.sent} עמדות`); loaders.overview();
  }, "עדכון");
};
// PowerShell on the selected stations (switch "remote_scripts", SuperAdmin only)
$("#btn-sel-script").onclick = () => {
  const ids = [...state.selected];
  dialog(`PowerShell — ${ids.length} עמדות`, [
    { html: `<p class="muted small">רץ כ-SYSTEM בכל עמדה שנבחרה: ${esc(ids.join(", "))}. הסקריפט המלא נשמר ביומן. הפלט מופיע ב"פקודות אחרונות", ולחיצה על שורה מציגה אותו במלואו.</p>` },
    { name: "script", label: "סקריפט", type: "textarea", value: "Get-ComputerInfo | Select-Object CsName, OsName, OsVersion", required: true },
    { name: "timeout", label: "זמן מרבי (שניות)", type: "number", min: 5, value: 120 },
  ], async v => {
    const res = await api("POST", "commands", { station_ids: ids, type: "RunScript", params: { script: v.script, timeout_sec: +v.timeout || 120 } });
    const bad = res.filter(r => r.error);
    toast(bad.length ? `נשלח, ${bad.length} נכשלו` : `נשלח ל-${ids.length} עמדות`, bad.length > 0); loaders.overview();
  }, "הרצה");
};
$("#sel-all").onchange = e => { state.selected = new Set(e.target.checked ? state.stations.map(s => s.StationID) : []); loaders.overview(); };
$$("[data-cmd]").forEach(b => b.onclick = () => {
  const type = b.dataset.cmd, ids = [...state.selected];
  const send = params => api("POST", "commands", { station_ids: ids, type, params }).then(res => {
    const bad = res.filter(r => r.error);
    toast(bad.length ? `נשלח, ${bad.length} נכשלו` : `"${CMD[type]}" נשלח ל-${ids.length} עמדות`, bad.length > 0);
    loaders.overview();
  });
  if (type === "SendMessage") return dialog("הודעה לעמדות", [{ name: "text", label: "טקסט", required: true }], v => send({ text: v.text }), "שליחה");
  if (type === "LockInput") return lockInputDialog(ids.length + " עמדות", m => send({ minutes: m }));
  if (type === "EnterMaintenance") return dialog("מצב תחזוקה", [{ name: "minutes", label: "למשך (דקות)", type: "number", value: 60, min: 1, required: true }], v => send({ minutes: +v.minutes }), "הפעלה");
  const danger = ["RebootHost", "ShutdownHost", "ForceLogoff"].includes(type);
  if (danger) return dialog(`${CMD[type]} — ${ids.length} עמדות`, [{ html: `<p>לבצע "${CMD[type]}" ב: ${esc(ids.join(", "))}?</p>` }], () => send(), CMD[type]);
  run(() => send());
});

// the "last heartbeat" text on every card ticks every second (stations report every 5 s)
setInterval(() => $$("[data-hb]").forEach(el => { el.textContent = ago(+el.dataset.hb || 0); }), 1000);
// and the cards refresh every 10 s even without events (status changes, sessions)
setInterval(() => { if ((location.hash.slice(1) || "overview") === "overview" && !$("#app").classList.contains("hidden") && !document.querySelector("dialog[open]")) loaders.overview().catch(() => { }); }, 10000);

const HIST = { "station.connected": "התחברה לשרת", "station.disconnected": "התנתקה מהשרת", "station.enrolled": "נרשמה", "station.cert_renewed": "תעודה חודשה",
  "station.revoked": "בוטלה", "session.start": "כניסת משתמש", "session.end": "סיום סשן", "station.quarantine": "הסגר", "remote.start": "שליטה מרחוק התחילה", "remote.stop": "שליטה מרחוק הסתיימה" };
async function showStationHistory(station) {
  const rows = await run(() => api("GET", `stations/${encodeURIComponent(station)}/history`));
  const fmtD = d => { try { const o = JSON.parse(d); return o.reason ? (END[o.reason] || o.reason) : ""; } catch { return ""; } };
  dialog(`היסטוריה — ${station}`, [{ html: table([["זמן", e => fmtTime(e.TS)], ["אירוע", e => HIST[e.Action] || `<span class="ltr">${esc(e.Action)}</span>`], ["פרטים", e => esc(fmtD(e.Details))], ["IP", e => `<span class="ltr">${esc(e.SourceIP)}</span>`]], (rows || []).slice(0, 100), "אין היסטוריה") }], async () => { }, "סגירה");
}

// ---------- screenshots & remote (T-15) ----------
async function showShots(station) {
  const list = await run(() => api("GET", `screenshots?station=${encodeURIComponent(station)}`));
  const imgs = (list || []).slice(0, 12).map(x => `<figure class="shot"><a href="#" data-shotid="${x.ID}"><img data-shotimg="${x.ID}" alt=""></a><figcaption>${fmtTime(x.TS)}</figcaption></figure>`).join("");
  dialog(`צילומי מסך — ${station}`, [{ html: `<div class="shots">${imgs || '<p class="muted">אין צילומים</p>'}</div>` }],
    async () => { await api("POST", "commands", { station_ids: [station], type: "Screenshot" }); toast("התבקש צילום חדש"); setTimeout(() => showShots(station), 2500); }, "צלם עכשיו");
}

// ---------- chat with a station (messages + the user's replies) ----------
let chatOpen = null;
async function openChat(station) {
  const dlg = h(`<dialog class="chat"><div class="toolbar"><b>צ'אט — ${esc(station)}</b><span class="spacer"></span><button data-close>סגירה</button></div>
    <div class="chat-log" data-log></div>
    ${can("commands") ? `<form class="chat-send"><input name="t" placeholder="הודעה לעמדה…" autocomplete="off" maxlength="2000"><button class="primary">שליחה</button></form>` : ""}</dialog>`);
  document.body.append(dlg);
  const log = $("[data-log]", dlg);
  const reload = async () => {
    const msgs = await api("GET", `stations/${encodeURIComponent(station)}/chat`);
    log.innerHTML = msgs.length ? msgs.map(m => `<div class="msg ${m.from_admin ? "admin" : "user"}"><div class="who">${esc(m.author)} · ${fmtTime(m.ts)}</div><div>${esc(m.text)}</div></div>`).join("")
      : `<p class="muted">אין עדיין הודעות. מה שתכתבו יופיע במסך העמדה, והמשתמש יוכל לענות.</p>`;
    log.scrollTop = log.scrollHeight;
  };
  chatOpen = { station, reload };
  const form = $("form", dlg);
  if (form) form.onsubmit = async e => {
    e.preventDefault();
    const t = form.t.value.trim();
    if (!t) return;
    try {
      const res = await api("POST", "commands", { station_ids: [station], type: "SendMessage", params: { text: t } });
      if (res[0] && res[0].error) { toast(res[0].error === "not_found" ? "העמדה לא נמצאה" : "לא נשלח", true); return; }
      form.t.value = ""; await reload();
    } catch (err) { toast(err.message, true); }
  };
  const close = () => { chatOpen = null; dlg.remove(); };
  $("[data-close]", dlg).onclick = close;
  dlg.addEventListener("cancel", e => { e.preventDefault(); close(); });
  dlg.showModal();
  await reload();
  if (form) form.t.focus();
}

function openRemote(station) {
  let pref = {};
  try { pref = JSON.parse(localStorage.getItem("remote_pref") || "{}"); } catch { }
  dialog(`חיבור למסך ${station}`, [
    { name: "notify", label: "העמדה תראה שהתחברתי", type: "checkbox", value: pref.notify !== false },
    ...(can("remote_control") ? [{ name: "lockin", label: "לנעול את העכבר והמקלדת בעמדה כל זמן שאני מחובר", type: "checkbox", value: !!pref.lockin },
      { name: "showname", label: "להציג את השם שלי ליד העכבר בעמדה (שם התצוגה, כשהעמדה רואה שהתחברתי)", type: "checkbox", value: !!pref.showname }] : []),
    { name: "speed", label: "מהירות", type: "select", value: pref.speed || "normal",
      options: [["fast", "מהיר (תמונה קטנה יותר)"], ["normal", "רגיל"], ["sharp", "חד (לקריאת טקסט קטן)"]] },
    { name: "method", label: "שיטת חיבור", type: "select", value: pref.method || "auto",
      options: [["auto", "אוטומטי — מנסה את הרגילה, ואם לא מגיעה תמונה עובר לבד לשיטה של נטפרי"], ["direct", "רגילה (מהירה)"], ["netfree", "מותאמת לנטפרי (התמונה עוברת כטקסט מוצפן)"]] },
    { html: `<p class="muted small">כל חיבור נרשם ביומן, גם בלי הודעה בעמדה.</p>` }],
    async v => {
      try { localStorage.setItem("remote_pref", JSON.stringify({ notify: v.notify, speed: v.speed, method: v.method, lockin: !!v.lockin, showname: !!v.showname })); } catch { }
      // the 3 speeds are for the regular method; for the others the panel decides
      if (v.method === "netfree") v.speed = "fast"; // text adds about a third: a smaller picture stays smooth
      else if (v.method !== "direct") v.speed = "normal";
      startRemoteView(station, v);
    }, "חיבור");
  // the speed choice only with the regular method
  const sp = $('#dlg [name="speed"]'), msel = $('#dlg [name="method"]');
  if (sp && msel) {
    const lab = sp.closest("label");
    const sync = () => lab.classList.toggle("hidden", msel.value !== "direct");
    msel.addEventListener("change", sync); sync();
  }
}

async function startRemoteView(station, opt) {
  const control = can("remote_control");
  let r;
  try { r = await api("POST", "remote", { station_id: station, level: control ? "control" : "view", speed: opt.speed, silent: !opt.notify, show_name: !!opt.showname }); }
  catch (e) { toast(e.code === "station_offline" ? "העמדה לא מחוברת" : e.code === "remote_disabled" ? "שליטה מרחוק כבויה בהגדרות" : e.message, true); return; }
  const dlg = h(`<dialog class="remote"><div class="toolbar"><b>${esc(station)}</b><span class="muted">${control ? "שליטה" : "צפייה בלבד"} · ${opt.notify ? "העמדה רואה שהתחברת" : "בלי הודעה בעמדה"} · נרשם ביומן</span><span class="spacer"></span><button data-close>סגירה</button></div>
    <img alt="" tabindex="0" draggable="false"><p class="muted small" data-status>מתחבר…</p>
    ${control ? `<div class="typebar">
      <input data-type placeholder="הקלידו כאן טקסט ולחצו Enter — הוא יוקלד בעמדה" autocomplete="off">
      <button data-send>שליחה</button>
      ${[["Enter", 13], ["⌫", 8], ["Tab", 9], ["Esc", 27], ["←", 37], ["→", 39], ["↑", 38], ["↓", 40], ["Del", 46]].map(k => `<button class="key" data-vk="${k[1]}">${k[0]}</button>`).join("")}
      <span class="muted small">או: לחיצה על התמונה ואז הקלדה ישירה</span>
      <span class="spacer"></span>
      <button data-lockin title="מי שיושב בעמדה לא יוכל להשתמש בעכבר ובמקלדת. אתה ממשיך לשלוט מכאן">🔒 נעילת העכבר והמקלדת בעמדה</button>
      <button data-unlockin>🔓 שחרור</button>
      <span class="lockstate" data-lockstate></span>
    </div>` : ""}</dialog>`);
  document.body.append(dlg);
  const img = $("img", dlg), status = $("[data-status]", dlg);
  let last = null, frames = 0, closed = false, polling = false, seq = 0, queue = [], flushing = false;
  const show = blob => { const u = URL.createObjectURL(blob); img.src = u; if (last) URL.revokeObjectURL(last); last = u; frames++; status.textContent = ""; };
  const showErr = e => { if (e) status.textContent = `העמדה לא מצליחה לצלם את המסך: ${e}`; else if (!frames) status.textContent = "מתחבר…"; };
  // over plain HTTP: NetFree and some proxies/tunnels block WebSockets
  // the connection is gone: no frozen picture, a clear message with "try again" / "exit"
  let lost = false, fails = 0;
  const disconnected = why => {
    if (lost || closed) return;
    lost = true; closed = true;
    try { if (ws) ws.close(); } catch { }
    api("POST", `remote/${r.remote_id}/stop`).catch(() => { });
    const ov = h(`<div class="remote-lost"><div><div class="big">🔌 החיבור התנתק</div><div class="muted">${esc(why || "")}</div>
      <div class="toolbar" style="justify-content:center"><button class="primary" data-retry>ניסיון חוזר</button><button data-exit>יציאה</button></div></div></div>`);
    img.replaceWith(ov);
    $(".typebar", dlg)?.classList.add("hidden");
    status.textContent = "";
    $("[data-retry]", ov).onclick = () => { finish(); startRemoteView(station, opt); };
    $("[data-exit]", ov).onclick = () => finish();
  };
  const method = opt.method || "auto";
  const asText = method !== "direct"; // over HTTP: "auto" uses the NetFree way (it works everywhere)
  const poll = async () => {
    polling = true;
    status.textContent = frames ? "" : (asText ? "מתחבר בשיטה של נטפרי…" : "מתחבר…");
    while (!closed) {
      try {
        const res = await fetch(`${API}remote/${r.remote_id}/frame?after=${seq}${asText ? "&fmt=json" : ""}`, { credentials: "same-origin", cache: "no-store" });
        if (res.status === 404) { disconnected("השליטה הסתיימה בשרת (פג זמן, העמדה התנתקה או שהחיבור נסגר)"); return; }
        if (res.status === 401) { disconnected("ההתחברות שלך ללוח פגה — צריך להיכנס מחדש"); return; }
        fails = 0;
        seq = +res.headers.get("X-Frame-Seq") || seq;
        const er = res.headers.get("X-Remote-Error");
        if (res.status === 200) show(asText ? await unscramble(res) : await res.blob());
        showErr(er ? decodeURIComponent(er.replace(/\+/g, " ")) : "");
      } catch {
        if (++fails >= 8) { disconnected("אין קשר לשרת"); return; } // ~10 seconds without the server
        await new Promise(ok => setTimeout(ok, 1000));
      }
    }
  };
  const flush = async () => {
    if (flushing || !queue.length) return;
    flushing = true;
    const batch = queue.splice(0, 100);
    try { await api("POST", `remote/${r.remote_id}/input`, batch); } catch { }
    flushing = false;
    if (queue.length) flush();
  };
  let ws = null;
  if (method === "netfree") poll();
  else {
    ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}${API}remote/${r.remote_id}/ws`);
    ws.binaryType = "blob";
    ws.onmessage = m => {
      if (typeof m.data === "string") { try { showErr(JSON.parse(m.data).error); } catch { } return; }
      show(m.data);
    };
    ws.onclose = () => { if (!closed && !polling) poll(); }; // blocked or dropped: go on over HTTP
    // open but no picture (a filter on the way, like NetFree, holds it): go on over HTTP
    setTimeout(() => { if (!frames && !closed && !polling) { try { ws.onclose = null; ws.close(); } catch { } poll(); } }, 6000);
  }
  const send = ev => {
    if (!control) return;
    if (!polling && ws && ws.readyState === 1) ws.send(JSON.stringify(ev));
    else { queue.push(ev); flush(); }
  };
  const pos = e => { const b = img.getBoundingClientRect(); return { x: Math.min(1, Math.max(0, (e.clientX - b.left) / b.width)), y: Math.min(1, Math.max(0, (e.clientY - b.top) / b.height)) }; };
  if (control) {
    let lastMove = 0;
    img.onmousemove = e => { if (Date.now() - lastMove > 30) { lastMove = Date.now(); send({ type: "move", ...pos(e) }); } };
    img.onmousedown = e => { e.preventDefault(); img.focus(); send({ type: "down", button: e.button, ...pos(e) }); };
    img.onmouseup = e => send({ type: "up", button: e.button, ...pos(e) });
    img.oncontextmenu = e => e.preventDefault();
    img.onwheel = e => { e.preventDefault(); send({ type: "wheel", delta: e.deltaY > 0 ? -120 : 120 }); };
    img.onkeydown = e => { e.preventDefault(); if (e.key.length === 1 && !e.ctrlKey && !e.altKey) send({ type: "text", text: e.key }); else send({ type: "key_down", vk: e.keyCode }); };
    img.onkeyup = e => { e.preventDefault(); if (!(e.key.length === 1 && !e.ctrlKey && !e.altKey)) send({ type: "key_up", vk: e.keyCode }); };
    // the typing row: a whole text at once (Hebrew too), and the common special keys
    const box = $("[data-type]", dlg);
    const sendText = () => {
      const t = box.value;
      if (!t) return;
      for (let i = 0; i < t.length; i += 200) send({ type: "text", text: t.slice(i, i + 200) });
      box.value = "";
    };
    box.onkeydown = e => { if (e.key === "Enter") { e.preventDefault(); sendText(); send({ type: "key_down", vk: 13 }); send({ type: "key_up", vk: 13 }); } };
    $("[data-send]", dlg).onclick = () => { sendText(); box.focus(); };
    $$("[data-vk]", dlg).forEach(b => b.onclick = () => { const vk = +b.dataset.vk; send({ type: "key_down", vk }); send({ type: "key_up", vk }); });
  }
  const lockBtn = $("[data-lockin]", dlg), unlockBtn = $("[data-unlockin]", dlg);
  const lockState = $("[data-lockstate]", dlg);
  const showLock = l => {
    if (!lockState) return;
    lockState.textContent = l ? `🔒 נעול ${lockText(l)}` : "";
    if (unlockBtn) unlockBtn.classList.toggle("hidden", !l);
    if (lockBtn) lockBtn.textContent = l ? "⏱ קביעת זמן אחר" : "🔒 נעילת העכבר והמקלדת בעמדה";
  };
  const lockCmd = minutes => sendLockInput(station, minutes).then(ok => {
    if (ok) showLock(minutes ? { until: Date.now() / 1000 + minutes * 60 } : null);
  });
  if (lockBtn) lockBtn.onclick = () => lockInputDialog(station, lockCmd, !!(state.inputLocks || {})[station]);
  if (unlockBtn) unlockBtn.onclick = () => lockCmd(0);
  showLock((state.inputLocks || {})[station]);
  if (control && opt.lockin) { // locked for as long as this live view is open (the station frees it when it ends)
    setTimeout(() => api("POST", "commands", { station_ids: [station], type: "LockInput", params: { while_remote: true } })
      .then(res => { if (!(res[0] && res[0].error)) { toast("העכבר והמקלדת בעמדה נעולים כל זמן שאתה מחובר"); showLock({ while_remote: true }); } }).catch(() => { }), 1500);
  }
  // closing the tab or the browser ends the control too (the server also ends it after 15 s without a viewer)
  const onLeave = () => { try { fetch(`${API}remote/${r.remote_id}/stop`, { method: "POST", keepalive: true, credentials: "same-origin", headers: { "X-CSRF-Token": csrf } }); } catch { } };
  window.addEventListener("pagehide", onLeave);
  const finish = () => { closed = true; window.removeEventListener("pagehide", onLeave); try { if (ws) ws.close(); } catch { } if (!lost) api("POST", `remote/${r.remote_id}/stop`).catch(() => { }); if (last) URL.revokeObjectURL(last); dlg.remove(); };
  const close = finish;
  $("[data-close]", dlg).onclick = close;
  dlg.addEventListener("cancel", e => { e.preventDefault(); close(); });
  dlg.showModal();
  img.focus(); // keys typed right away go to the station, not to the close button
}

// ---------- users ----------
loaders.users = async () => {
  const [users, groups] = await Promise.all([api("GET", "users"), api("GET", "groups")]);
  state.users = users; state.groups = groups || [];
  renderUsers();
};
function renderUsers() {
  const q = $("#user-search").value.trim();
  const rows = state.users.filter(u => !q || u.display_name.includes(q) || u.national_id.includes(q));
  const gname = id => (state.groups.find(g => g.ID === id) || {}).Name || "";
  const quota = u => [["יומי", u.quota_daily_sec], ["שבועי", u.quota_weekly_sec], ["חודשי", u.quota_monthly_sec], ["כולל", u.quota_total_sec]]
    .filter(x => x[1] != null).map(x => `${x[0]} ${fmtDur(x[1])}`).join(", ");
  $("#user-table").innerHTML = table([
    [`<input type="checkbox" id="usel-all" title="בחירת כולם">`, u => `<input type="checkbox" data-usel="${u.id}" ${state.userSel && state.userSel.has(u.id) ? "checked" : ""}>`],
    ["שם", u => esc(u.display_name) + (u.active ? "" : ' <span class="pill">לא פעיל</span>') + (u.locked ? ' <span class="pill critical">נעול</span>' : "") + (u.kiosk_admin ? ' <span class="pill">מנהל קיוסק</span>' : "")],
    ["ת.ז.", u => `<span class="ltr">${esc(u.national_id)}</span>`], ["קבוצה", u => esc(gname(u.role_group_id))],
    ["זמן", u => fmtDur(u.time_sec)], ["קרדיט", u => fmtMoney(u.credit_agorot)], ["מכסות", u => esc(quota(u))],
    ["", u => [can("balance") && `<button class="link" data-topup="${u.id}">טעינה</button>`,
      can("users") && `<button class="link" data-edit="${u.id}">עריכה</button>`,
      can("users") && `<button class="link" data-pw="${u.id}">סיסמה</button>`,
      `<button class="link" data-hist="${u.id}">היסטוריה</button>`].filter(Boolean).join("")],
  ], rows, q ? "לא נמצאו משתמשים" : "אין משתמשים עדיין");
  $$("[data-topup]").forEach(b => b.onclick = () => topup(+b.dataset.topup));
  $$("[data-edit]").forEach(b => b.onclick = () => editUser(state.users.find(u => u.id === +b.dataset.edit)));
  $$("[data-pw]").forEach(b => b.onclick = () => dialog("סיסמה חדשה למשתמש", [{ name: "password", label: "סיסמה (4 תווים לפחות)", required: true }],
    v => api("POST", `users/${b.dataset.pw}/password`, { password: v.password }).then(() => toast("הסיסמה עודכנה"))));
  $$("[data-hist]").forEach(b => b.onclick = () => history_(+b.dataset.hist));
  if (typeof bindUserSelection === "function") bindUserSelection();
  if (typeof renderGroups === "function") renderGroups();
}
$("#user-search").oninput = renderUsers;

const minOrNull = v => v === "" || v == null ? null : Math.round(+v * 60);
const toMin = s => s == null ? "" : Math.round(s / 60);
function userFields(u = {}) {
  return [
    { name: "display_name", label: "שם מלא", value: u.display_name, required: true },
    ...(u.id ? [] : [{ name: "national_id", label: "ת.ז. (שם הכניסה)", required: true, ltr: true }, { name: "password", label: "סיסמה", required: true }]),
    { name: "role_group_id", label: "קבוצה", type: "select", value: u.role_group_id ?? "", options: [["", "(ללא)"], ...state.groups.map(g => [g.ID, g.Name])] },
    { name: "max_concurrent", label: "מספר עמדות במקביל", type: "number", min: 1, value: u.max_concurrent || 1 },
    ...limitFields(u, "כמו הקבוצה / ברירת המחדל"),
    ...userExtraFields(u),
    { name: "active", label: "פעיל", type: "checkbox", value: u.id ? u.active : true },
    ...(can("settings") ? [{ name: "kiosk_admin", label: "מנהל קיוסק — בכניסה בעמדה יכול לבחור לצאת מהקיוסק (בלי סיסמת יציאה)", type: "checkbox", value: !!u.kiosk_admin }] : []),
  ];
}
function userBody(v) {
  return { display_name: v.display_name, national_id: v.national_id, password: v.password,
    role_group_id: v.role_group_id === "" ? null : +v.role_group_id, max_concurrent: +v.max_concurrent || 1, active: v.active,
    ...limitBody(v), hours_json: hoursRead("uh", v), ...(can("settings") ? { kiosk_admin: !!v.kiosk_admin } : {}) };
}
$("#btn-add-user").onclick = async () => {
  const ac = await appChoices(0);
  dialog("משתמש חדש", [...userFields(), { html: ac.html }], async v => {
    const r = await api("POST", "users", userBody(v));
    const ids = ac.ids(v);
    if (ids.length) await api("PUT", `users/${r.id}/apps`, { app_ids: ids });
    toast("המשתמש נוסף"); loaders.users();
  });
};
async function appChoices(userId) {
  const [apps, mine] = await Promise.all([api("GET", "apps"), userId ? api("GET", `users/${userId}/apps`) : []]);
  const own = apps.filter(a => !a.for_all);
  const html = `<fieldset class="apps-pick"><legend>תוכנות פתוחות למשתמש</legend>` +
    (apps.filter(a => a.for_all).length ? `<p class="muted small">פתוחות לכולם: ${apps.filter(a => a.for_all).map(a => esc(a.name)).join(", ")}</p>` : "") +
    (own.length ? own.map(a => `<label class="check"><input type="checkbox" name="app_${a.id}" ${mine.includes(a.id) ? "checked" : ""}> ${esc(a.name)}</label>`).join("") : `<p class="muted small">אין בקטלוג תוכנות שנפתחות לפי משתמש</p>`) +
    `</fieldset>`;
  return { html, ids: v => own.filter(a => v["app_" + a.id]).map(a => a.id) };
}
async function siteChoices(userId) {
  const [sites, mine] = await Promise.all([api("GET", "sites"), userId ? api("GET", `users/${userId}/sites`) : []]);
  const own = sites.filter(x => !x.for_all);
  const html = `<fieldset class="apps-pick"><legend>אתרים פתוחים למשתמש</legend>` +
    (sites.filter(x => x.for_all).length ? `<p class="muted small">פתוחים לכולם: ${sites.filter(x => x.for_all).map(x => esc(x.domain)).join(", ")}</p>` : "") +
    (own.length ? own.map(x => `<label class="check"><input type="checkbox" name="site_${x.id}" ${mine.includes(x.id) ? "checked" : ""}> <span class="ltr">${esc(x.domain)}</span></label>`).join("") : `<p class="muted small">אין אתרים שנפתחים לפי משתמש</p>`) +
    `</fieldset>`;
  return { html, ids: v => own.filter(x => v["site_" + x.id]).map(x => x.id) };
}
async function editUser(u) {
  const ac = await appChoices(u.id);
  const sc = await siteChoices(u.id);
  const temp = await tempAppsHtml(u.id);
  dialog(`עריכה — ${u.display_name}`, [...userFields(u), { html: ac.html }, { html: temp }, { html: sc.html }], async v => {
    const b = userBody(v); delete b.national_id; delete b.password;
    await api("PUT", `users/${u.id}`, b);
    if (can("users")) await api("PUT", `users/${u.id}/apps`, { app_ids: ac.ids(v) });
    if (can("users")) await api("PUT", `users/${u.id}/sites`, { site_ids: sc.ids(v) });
    toast("נשמר"); loaders.users();
  });
  bindRevoke(u.id);
  if (can("users")) { // delete, at the bottom of the card
    const del = h(`<button type="button" class="danger" id="dlg-del-user">מחיקת המשתמש</button>`);
    $("#dlg .actions").append(del);
    del.onclick = () => {
      $("#dlg").close();
      dialog(`מחיקת ${u.display_name}`, [{ html: `<p>המשתמש לא יוכל להיכנס יותר ולא יופיע ברשימות. ההיסטוריה שלו (שימושים, תשלומים, פניות) נשמרת בדוחות ובקופה.</p><p>אם הוא מחובר עכשיו לעמדה, הוא ינותק.</p>` }],
        async () => { await api("DELETE", `users/${u.id}`); toast("המשתמש נמחק"); loaders.users(); }, "מחיקה");
    };
    $("#dlg").addEventListener("close", () => del.remove(), { once: true });
  }
}
function topup(id) {
  const u = state.users.find(x => x.id === id);
  const key = uuid(); // one key per dialog: a double click never charges twice
  dialog(`טעינה — ${u.display_name}`, [
    { html: `<p class="muted">יתרה: ${fmtDur(u.time_sec)} · ${fmtMoney(u.credit_agorot)}</p>` },
    { name: "reason", label: "סוג", type: "select", value: "topup", options: [["topup", "טעינה"], ["refund", "החזר"], ["adjust", "תיקון (אפשר שלילי)"]] },
    { html: `<div class="row2">` },
    { name: "minutes", label: "דקות", type: "number", value: "", step: 1 },
    { name: "shekel", label: "קרדיט (₪)", type: "number", value: "", step: "0.01" },
    { html: `</div>` },
    { name: "note", label: "הערה" },
  ], async v => {
    const body = { delta_time_sec: Math.round((+v.minutes || 0) * 60), delta_agorot: Math.round((+v.shekel || 0) * 100), reason: v.reason, note: v.note, idem_key: key };
    if (!body.delta_time_sec && !body.delta_agorot) throw new Error("לא הוזן סכום");
    await api("POST", `users/${id}/ledger`, body); toast("עודכן"); loaders.users();
  }, "שמירה");
}
async function history_(id) {
  const u = state.users.find(x => x.id === id);
  const d = await run(() => api("GET", `users/${id}/ledger`));
  const ledger = table([["זמן", e => fmtTime(e.CreatedAt)], ["סוג", e => ({ topup: "טעינה", usage: "שימוש", refund: "החזר", adjust: "תיקון", import: "ייבוא" }[e.Reason] || esc(e.Reason))],
    ["זמן", e => e.DeltaTime ? (e.DeltaTime > 0 ? "+" : "−") + fmtDur(Math.abs(e.DeltaTime)) : ""], ["קרדיט", e => e.DeltaAgorot ? fmtMoney(e.DeltaAgorot) : ""], ["הערה", e => esc(e.Note)]],
    (d.ledger || []).slice(0, 50), "אין תנועות");
  const sess = table([["נכנס", s => fmtTime(s.StartedAt)], ["יצא", s => s.EndedAt ? fmtTime(s.EndedAt) : '<span class="pill success">עדיין בפנים</span>'],
    ["עמדה", s => esc(s.StationID)], ["זמן", s => fmtDur(s.SecondsUsed)], ["עלות", s => s.CostAgorot ? fmtMoney(s.CostAgorot) : ""],
    ["איך יצא", s => s.EndedAt ? (END[s.EndReason] || esc(s.EndReason)) : ""]],
    (d.sessions || []).slice(0, 50), "אין שימושים");
  dialog(`היסטוריה — ${u.display_name}`, [{ html: `<h4>שימושים — מתי נכנס ומתי יצא</h4>${sess}<h4>טעינות, החזרים והדפסות</h4>${ledger}` }], async () => { }, "סגירה");
}
$("#btn-add-group").onclick = async () => {
  const pols = await api("GET", "policies") || [];
  dialog("קבוצת משתמשים חדשה", [{ name: "name", label: "שם", required: true },
  { name: "policy", label: "מדיניות ברירת מחדל", type: "select", options: [["", "(ללא)"], ...pols.map(p => [p.ID, p.Name])] }],
    async v => { await api("POST", "groups", { name: v.name, default_policy_id: v.policy ? +v.policy : null }); toast("הקבוצה נוספה"); loaders.users(); });
};

// ---------- stations ----------
loaders.stations = async () => {
  const sts = await api("GET", "stations");
  state.stations = sts;
  $("#station-table").innerHTML = table([
    ["מזהה", s => `<b>${esc(s.StationID)}</b>`], ["שם", s => esc(s.DisplayName)], ["קבוצה", s => esc(s.GroupName)],
    ["מצב", s => `<span class="pill ${esc(s.Status)}">${STATUS[s.Status] || esc(s.Status)}</span>`],
    ["IP / MAC", s => `<span class="ltr">${esc(s.LastIP)}${s.MAC ? " · " + esc(s.MAC) : ""}</span>${s.ReservedIP ? `<br><span class="muted small">שמור: ${esc(s.ReservedIP)}</span>` : ""}`],
    ["גרסה", s => esc(s.ServiceVersion)], ["תעודה עד", s => fmtTime(s.CertExpiresAt)],
    ["", s => `<button class="link" data-tok="${esc(s.StationID)}">קוד רישום</button><button class="link" data-sedit="${esc(s.StationID)}">עריכה</button>` +
      (can("power") ? `<button class="link" data-quar="${esc(s.StationID)}">${s.Status === "Quarantined" ? "שחרור מהסגר" : "הסגר"}</button>` : "") +
      (s.Revoked ? "" : `<button class="link danger" data-revoke="${esc(s.StationID)}">ביטול</button>`)],
  ], sts, "אין עמדות");
  const keys = await api("GET", "install-keys").catch(() => []);
  const now = Date.now() / 1000;
  $("#installkey-table").innerHTML = table([["תיאור", k => esc(k.label || "—")], ["נוצר", k => fmtTime(k.created_at)], ["בתוקף עד", k => fmtTime(k.expires_at)],
    ["התקנות", k => `${k.uses} / ${k.max_uses}`],
    ["מצב", k => k.revoked ? '<span class="pill critical">בוטל</span>' : k.expires_at < now ? '<span class="pill">פג</span>' : k.uses >= k.max_uses ? '<span class="pill">נוצל</span>' : '<span class="pill success">פעיל</span>'],
    ["", k => !k.revoked && k.expires_at >= now ? `<button class="link danger" data-keyrev="${k.id}">ביטול</button>` : ""]], keys, "אין מפתחות התקנה");
  $$("[data-keyrev]").forEach(b => b.onclick = () => run(() => api("POST", `install-keys/${b.dataset.keyrev}/revoke`), "המפתח בוטל").then(loaders.stations));
  $$("[data-tok]").forEach(b => b.onclick = async () => {
    const r = await run(() => api("POST", `stations/${b.dataset.tok}/token`));
    const cmd = `kiosk-service enroll -server ${location.hostname}:8443 -station ${r.station_id} -token ${r.token} -ca-fingerprint ${r.ca_fingerprint}`;
    dialog(`קוד רישום — ${r.station_id}`, [{ html: `<p>קוד חד-פעמי, תקף 24 שעות:</p><p class="secret" dir="ltr">${esc(r.token)}</p>
      <p>טביעת האצבע של השרת (ההתקנה בודקת אותה כדי לוודא שהיא מדברת עם השרת הנכון):</p><p class="secret small" dir="ltr">${esc(r.ca_fingerprint.slice(0, 32))}</p>
      <p class="muted small">ההתקנה בעמדה מבקשת את שני הערכים. אפשר גם להריץ ידנית (כמנהל):</p><pre class="code" dir="ltr">${esc(cmd)}</pre>` }], async () => { }, "סגירה");
  });
  $$("[data-sedit]").forEach(b => b.onclick = () => {
    const s = sts.find(x => x.StationID === b.dataset.sedit);
    dialog(`עריכה — ${s.StationID}`, [
      { name: "display_name", label: "שם", value: s.DisplayName }, { name: "group", label: "קבוצת עמדות (למשל חדר)", value: s.GroupName },
      { name: "reserved_ip", label: "IP שמור (DHCP reservation)", value: s.ReservedIP, ltr: true, hint: s.MAC ? `MAC: ${s.MAC}` : "" },
      { name: "notes", label: "הערות", value: s.Notes }],
      async v => { await api("PUT", `stations/${s.StationID}`, { display_name: v.display_name, group: v.group, reserved_ip: v.reserved_ip, notes: v.notes }); toast("נשמר"); loaders.stations(); });
  });
  $$("[data-quar]").forEach(b => b.onclick = () => {
    const on = !(sts.find(x => x.StationID === b.dataset.quar).Status === "Quarantined");
    run(() => api("POST", `stations/${b.dataset.quar}/quarantine`, { on }), on ? "העמדה בהסגר ונעולה" : "שוחררה").then(loaders.stations);
  });
  $$("[data-revoke]").forEach(b => b.onclick = () => dialog(`ביטול עמדה ${b.dataset.revoke}`,
    [{ html: "<p>התעודה של העמדה תבוטל מיד והיא לא תוכל להתחבר. כדי להחזיר אותה צריך קוד רישום חדש.</p>" }],
    async () => { await api("POST", `stations/${b.dataset.revoke}/revoke`); toast("בוטלה"); loaders.stations(); }, "ביטול העמדה"));
};
$("#btn-install-config").onclick = () => dialog("קובץ הגדרות להתקנת עמדות", [
  { html: `<p class="muted small">הקובץ מכיל מפתח התקנה. מי שמחזיק אותו יכול לרשום עמדות עד שהמפתח פג או מבוטל, אז שמרו עליו כמו על סיסמה. אפשר לבטל אותו כאן בכל רגע.</p>` },
  { name: "server", label: "כתובת השרת כפי שהעמדות רואות אותו", value: `${location.hostname}:8443`, required: true, ltr: true },
  { name: "label", label: "תיאור (למשל: חדר א)", value: "" },
  { html: `<div class="row2">` },
  { name: "days", label: "תוקף (ימים)", type: "number", min: 1, value: 7 },
  { name: "max_uses", label: "מספר התקנות מרבי", type: "number", min: 1, value: 50 },
  { html: `</div>` },
  { name: "station_prefix", label: "קידומת למזהה העמדה", value: "PC-", ltr: true, hint: "עמדה 5 תקבל את המזהה PC-05, ויוצג \"עמדה 5\"" },
  { name: "static_ip", label: "IP פנימי קבוע לפי מספר העמדה", type: "checkbox", value: true },
  { name: "first_ip", label: "ה-IP של עמדה 1", value: "", ltr: true, placeholder: "192.168.1.101",
    hint: "עמדה N תקבל את ה-IP הזה + (N-1). ה-Gateway, ה-DNS והמסכה נלקחים מהרשת שהמחשב מחובר אליה. בחרו טווח מחוץ לטווח ה-DHCP של הנתב" },
], async v => {
  const body = { server: v.server.trim(), label: v.label, days: +v.days, max_uses: +v.max_uses, station_prefix: v.station_prefix.trim(), static_ip: v.static_ip, first_ip: v.first_ip.trim() };
  if (body.static_ip && !body.first_ip) throw new Error("הזינו את ה-IP של עמדה 1, או בטלו IP קבוע");
  const cfg = await api("POST", "install-keys", body);
  const url = URL.createObjectURL(new Blob([JSON.stringify(cfg, null, 2)], { type: "application/json" }));
  const a = document.createElement("a"); a.href = url; a.download = "kiosk-station.json"; document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
  toast("הקובץ ירד — שמרו אותו ליד KioskStation-Setup.exe"); loaders.stations();
}, "הורדת הקובץ");
$("#btn-add-station").onclick = () => dialog("עמדה חדשה", [
  { name: "station_id", label: "מזהה (יוצג במסך הנעילה)", required: true, ltr: true, placeholder: "LAB-01" },
  { name: "display_name", label: "שם" }, { name: "group", label: "קבוצת עמדות (למשל חדר)" }],
  async v => { await api("POST", "stations", v); toast("נוספה"); loaders.stations(); });

// ---------- policies ----------
const POLICY_TEMPLATE = {
  enforce_block: true,
  apps: [{ kind: "path", value: "c:\\program files\\mozilla firefox\\firefox.exe", app_name: "Firefox" }],
  allow_urls: ["wikipedia.org"], block_urls: [],
  schedule: [{ days: [0, 1, 2, 3, 4], from: "08:00", to: "22:00" }],
  features: {},
};
loaders.policies = async () => {
  const [pols, as, sts, users] = await Promise.all([api("GET", "policies"), api("GET", "assignments"), api("GET", "stations"), api("GET", "users")]);
  state.policies = pols || []; state.users = users;
  const pname = id => (state.policies.find(p => p.ID === id) || {}).Name || `#${id}`;
  $("#policy-table").innerHTML = table([["שם", p => `<b>${esc(p.Name)}</b>`], ["גרסה", p => p.Version], ["עודכן", p => fmtTime(p.UpdatedAt)],
    ["", p => can("policy") ? `<button class="link" data-pedit="${p.ID}">עריכה</button><button class="link" data-proll="${p.ID}">חזרה לגרסה</button>` : ""]], state.policies, "אין מדיניות");
  const tname = a => a.TargetType === "user" ? (users.find(u => String(u.id) === a.TargetID) || {}).display_name || a.TargetID :
    a.TargetType === "group" ? ((state.groups.find(g => String(g.ID) === a.TargetID) || {}).Name || a.TargetID) : a.TargetType === "global" ? "" : a.TargetID;
  $("#assign-table").innerHTML = table([["יעד", a => `${TARGET[a.TargetType] || a.TargetType} ${esc(tname(a))}`], ["מדיניות", a => esc(pname(a.PolicyID))], ["עדיפות", a => a.Priority],
    ["", a => can("policy") ? `<button class="link danger" data-unassign='${esc(JSON.stringify({ target_type: a.TargetType, target_id: a.TargetID, policy_id: a.PolicyID }))}'>הסרה</button>` : ""]], as, "אין שיוכים");
  $$("[data-pedit]").forEach(b => b.onclick = () => editPolicy(state.policies.find(p => p.ID === +b.dataset.pedit)));
  $$("[data-proll]").forEach(b => b.onclick = () => {
    const p = state.policies.find(x => x.ID === +b.dataset.proll);
    dialog(`חזרה לגרסה — ${p.Name}`, [{ name: "version", label: `גרסה (נוכחית ${p.Version})`, type: "number", min: 1, required: true }],
      async v => { await api("POST", `policies/${p.ID}/rollback`, { version: +v.version }); toast("שוחזר כגרסה חדשה"); loaders.policies(); });
  });
  $$("[data-unassign]").forEach(b => b.onclick = () => run(() => api("DELETE", "assignments", JSON.parse(b.dataset.unassign)), "הוסר").then(loaders.policies));
  $("#pv-station").innerHTML = sts.map(s => `<option>${esc(s.StationID)}</option>`).join("");
  $("#pv-user").innerHTML = `<option value="">(בלי משתמש)</option>` + users.map(u => `<option value="${u.id}">${esc(u.display_name)}</option>`).join("");
};
// Policy editor: a form like the rest of the panel; the JSON is still there
// under "advanced" for anything the form does not cover.
const POL_KINDS = [["path", "נתיב (קובץ, או תיקייה שמסתיימת ב-\\)"], ["signature", "מפרסם חתום"], ["hash", "SHA-256 של הקובץ"]];
function polAppRow(a) {
  return `<div class="exrow polapp">
    <input data-pa="app_name" value="${esc(a.app_name || "")}" placeholder="שם בתפריט">
    <select data-pa="kind">${POL_KINDS.map(k => `<option value="${k[0]}" ${k[0] === (a.kind || "path") ? "selected" : ""}>${k[1]}</option>`).join("")}</select>
    <input data-pa="value" dir="ltr" value="${esc(a.value || "")}" placeholder="C:\\Program Files\\...\\app.exe">
    <label class="check small"><input type="checkbox" data-pa="system" ${a.system ? "checked" : ""}> מערכת (מוסתרת, עולה לבד)</label>
    <button type="button" class="link danger" data-padel title="הסרה">✕</button></div>`;
}
async function editPolicy(p) {
  const isNew = !p;
  let b;
  try { b = p ? JSON.parse(p.BodyJSON) : JSON.parse(JSON.stringify(POLICY_TEMPLATE)); } catch { b = {}; }
  const catalog = await api("GET", "apps").catch(() => []);
  const feats = b.features || {};
  const triple = k => `<select data-feat="${k}">${[["", "כמו בהגדרות"], ["1", "פעיל"], ["0", "כבוי"]].map(o => `<option value="${o[0]}" ${(o[0] === "" ? !(k in feats) : (k in feats) && feats[k] === (o[0] === "1")) ? "selected" : ""}>${o[1]}</option>`).join("")}</select>`;
  const known = new Set(["enforce_block", "apps", "allow_urls", "block_urls", "fail_mode", "schedule", "features"]);
  dialog(isNew ? "מדיניות חדשה" : `עריכה — ${p.Name}`, [
    { name: "name", label: "שם", value: p ? p.Name : "", required: true },
    { html: `<div class="poled">
      <h4>תוכנות</h4>
      <label class="check"><input type="checkbox" name="enforce_block" ${b.enforce_block !== false ? "checked" : ""}> לחסום כל תוכנה שאינה ברשימה</label>
      <div id="pol-apps">${(b.apps || []).map(polAppRow).join("") || ""}</div>
      <div class="toolbar">
        <select id="pol-cat"><option value="">+ הוספה מהקטלוג…</option>${catalog.map(c => `<option value="${c.id}">${esc(c.name)}${c.kind === "system" ? " (מערכת)" : ""} — ${esc(c.path.length > 50 ? "…" + c.path.slice(-50) : c.path)}</option>`).join("")}</select>
        <button type="button" class="link" id="pol-add">+ שורה ריקה</button>
      </div>
      <h4>אתרים</h4>
      <div class="cols2">
        <label>אתרים מותרים (שורה לכל אתר)<textarea name="allow_urls" dir="ltr" rows="4" placeholder="wikipedia.org">${esc((b.allow_urls || []).join("\n"))}</textarea></label>
        <label>אתרים חסומים (שורה לכל אתר)<textarea name="block_urls" dir="ltr" rows="4">${esc((b.block_urls || []).join("\n"))}</textarea></label>
      </div>
      ${hoursHtml("ph", b.schedule && b.schedule.length ? JSON.stringify(b.schedule) : "always", null)}
      <h4>כשאין חיבור לשרת</h4>
      <label><select name="fail_mode">${[["", "כמו בהגדרות"], ["LOCK", "לנעול את העמדה"], ["GRACE", "להמשיך לעבוד זמנית"]].map(o => `<option value="${o[0]}" ${o[0] === (b.fail_mode || "") ? "selected" : ""}>${o[1]}</option>`).join("")}</select></label>
      <h4>מתגים במדיניות הזו</h4>
      <div class="polfeats">${Object.keys(FEATURE).map(k => `<label>${esc(FEATURE[k][0])}${triple(k)}</label>`).join("")}</div>
      <details><summary>מתקדם (JSON)</summary>
        <label class="check"><input type="checkbox" name="use_json"> לשמור את ה-JSON הזה במקום הטופס</label>
        <textarea name="body_json" dir="ltr" rows="10">${esc(JSON.stringify(b, null, 2))}</textarea>
      </details></div>` },
  ], async v => {
    let body;
    if (v.use_json) {
      try { body = JSON.parse(v.body_json); } catch { throw new Error("ה-JSON לא תקין"); }
    } else {
      body = {};
      for (const k of Object.keys(b)) if (!known.has(k)) body[k] = b[k]; // fields the form does not show stay
      body.enforce_block = !!v.enforce_block;
      body.apps = $$("#pol-apps .polapp").map(r => {
        const a = { kind: $("[data-pa=kind]", r).value, value: $("[data-pa=value]", r).value.trim() };
        const n = $("[data-pa=app_name]", r).value.trim();
        if (n) a.app_name = n;
        if ($("[data-pa=system]", r).checked) a.system = true;
        return a;
      }).filter(a => a.value);
      for (const a of body.apps) if (a.kind === "path" && !/^[a-zA-Z]:\\|^\\\\|^%/.test(a.value)) throw new Error(`נתיב לא מלא: ${a.value}`);
      const lines = t => t.split("\n").map(x => x.trim()).filter(Boolean);
      body.allow_urls = lines(v.allow_urls); body.block_urls = lines(v.block_urls);
      const hrs = hoursRead("ph", v);
      body.schedule = hrs === "always" || !hrs ? [] : JSON.parse(hrs);
      if (v.fail_mode) body.fail_mode = v.fail_mode;
      const f = {};
      $$("[data-feat]").forEach(sel => { if (sel.value !== "") f[sel.dataset.feat] = sel.value === "1"; });
      body.features = f;
      for (const k of ["allow_urls", "block_urls", "schedule"]) if (!body[k].length) delete body[k];
      if (!Object.keys(body.features).length) delete body.features;
    }
    if (isNew) await api("POST", "policies", { name: v.name, body });
    else await api("PUT", `policies/${p.ID}`, { name: v.name, body });
    toast("נשמר ונשלח לעמדות"); loaders.policies();
  }, "שמירה");
  const bindRows = () => $$("#pol-apps [data-padel]").forEach(x => x.onclick = () => x.closest(".polapp").remove());
  bindRows();
  $("#pol-add").onclick = () => { $("#pol-apps").insertAdjacentHTML("beforeend", polAppRow({})); bindRows(); };
  $("#pol-cat").onchange = e => {
    const c = catalog.find(x => String(x.id) === e.target.value);
    e.target.value = "";
    if (!c) return;
    $("#pol-apps").insertAdjacentHTML("beforeend", polAppRow({ app_name: c.name, kind: "path", value: c.path, system: c.kind === "system" }));
    bindRows();
  };
  $("#dlg").classList.add("wide");
  $("#dlg").addEventListener("close", () => $("#dlg").classList.remove("wide"), { once: true });
}
$("#btn-add-policy").onclick = () => editPolicy(null);
$("#btn-add-assign").onclick = async () => {
  const [sts, groups] = [await api("GET", "stations"), await api("GET", "groups") || []];
  dialog("שיוך מדיניות", [
    { name: "policy_id", label: "מדיניות", type: "select", options: state.policies.map(p => [p.ID, p.Name]) },
    { name: "target_type", label: "חלה על", type: "select", options: Object.entries(TARGET) },
    { name: "target_id", label: "מזהה היעד", hint: "עמדה: מזהה העמדה · קבוצת עמדות: שם הקבוצה · משתמש: ת.ז. · קבוצת משתמשים: שם הקבוצה · כל העמדות: ריק" },
    { name: "priority", label: "עדיפות (גבוה גובר באותה רמה)", type: "number", value: 0 },
  ], async v => {
    let id = v.target_id.trim();
    if (v.target_type === "user") { const u = state.users.find(x => x.national_id === id.padStart(9, "0") || String(x.id) === id); if (!u) throw new Error("משתמש לא נמצא"); id = String(u.id); }
    if (v.target_type === "group") { const g = groups.find(x => x.Name === id || String(x.ID) === id); if (!g) throw new Error("קבוצה לא נמצאה"); id = String(g.ID); }
    if (v.target_type === "station" && !sts.find(s => s.StationID === id)) throw new Error("עמדה לא נמצאה");
    await api("POST", "assignments", { target_type: v.target_type, target_id: id, policy_id: +v.policy_id, priority: +v.priority || 0 });
    toast("שויך"); loaders.policies();
  });
};
$("#btn-preview").onclick = () => run(async () => {
  const st = $("#pv-station").value; if (!st) return;
  const r = await api("GET", `policy-preview?station=${encodeURIComponent(st)}&user=${$("#pv-user").value || 0}`);
  $("#preview").textContent = JSON.stringify(r, null, 2);
});

// ---------- settings ----------
// programs, limits, kiosk and the file browser are parts of the settings
const settingsPage = () => loaders.settings();
loaders.settings = async () => {
  const [s, sts, exits] = await Promise.all([api("GET", "settings"), api("GET", "stations"), can("view") ? api("GET", "exit-password") : []]);
  const editable = can("settings");
  const featHtml = k => `<div class="feat"><div>${esc(FEATURE[k][0])}${FEATURE[k][1] ? `<div class="muted small">${esc(FEATURE[k][1])}</div>` : ""}</div>
    <label class="switch"><input type="checkbox" data-feat="${k}" ${s.features[k] ? "checked" : ""} ${editable ? "" : "disabled"}><span></span></label></div>`;
  $$("[data-featgroup]").forEach(el => {
    const g = el.dataset.featgroup;
    el.innerHTML = Object.keys(FEATURE).filter(k => k in s.features && (FEAT_PAGE[k] || "advanced") === g).map(featHtml).join("");
  });
  $("#card-adv-feats").classList.toggle("hidden", !$("#card-adv-feats [data-feat]"));
  $$("[data-featgroup] [data-feat]").forEach(i => i.onchange = () => run(() => api("PUT", "settings", { features: { [i.dataset.feat]: i.checked } }), "נשמר").catch(() => { i.checked = !i.checked; }));
  const days = ["ראשון", "שני", "שלישי", "רביעי", "חמישי", "שישי", "שבת"];
  if (typeof renderDefaults === "function") renderDefaults(s);
  if (typeof renderExplorer === "function") renderExplorer(s);
  const setHtml = k => {
    let input;
    if (k === "concurrent_policy") input = `<select data-set="${k}">${[["ask", "לשאול את המשתמש אם לנתק את העמדה האחרת"], ["reject", "לדחות את הכניסה השנייה"], ["takeover", "לנתק את העמדה האחרת בלי לשאול"]].map(o => `<option value="${o[0]}" ${s.settings[k] === o[0] ? "selected" : ""}>${o[1]}</option>`).join("")}</select>`;
    else if (k === "bar_mode") input = `<select data-set="${k}">${[["free", "נגרר לכל מקום במסך"], ["top", "נגרר רק לאורך החלק העליון"], ["fixed", "קבוע למעלה באמצע"]].map(o => `<option value="${o[0]}" ${s.settings[k] === o[0] ? "selected" : ""}>${o[1]}</option>`).join("")}</select>`;
    else if (k === "week_starts_on") input = `<select data-set="${k}">${days.map((d, i) => `<option value="${i}" ${+s.settings[k] === i ? "selected" : ""}>${d}</option>`).join("")}</select>`;
    else input = `<input data-set="${k}" value="${esc(s.settings[k])}" ${TEXT_SETTINGS.has(k) ? 'dir="ltr"' : 'type="number"'}>`;
    return `<label>${esc(SETTING[k][0])}${input}${SETTING[k][1] ? `<span class="muted small">${esc(SETTING[k][1])}</span>` : ""}</label>`;
  };
  $$("[data-setgroup]").forEach(el => {
    const g = el.dataset.setgroup;
    el.innerHTML = Object.keys(SETTING).filter(k => k in s.settings && (SET_PAGE[k] || "advanced") === g).map(setHtml).join("");
  });
  $$("[data-set]").forEach(i => i.disabled = !editable);
  const [apps, presets] = await Promise.all([api("GET", "apps"), api("GET", "apps/presets")]);
  $("#preset-list").innerHTML = presets.map(p => `<div class="preset">
      <b>${esc(p.name)}</b> <span class="pill">${p.kind === "system" ? "מערכת" : "בתפריט"}</span>
      ${p.added === "for_all" ? '<span class="pill success">✔ פתוחה לכולם</span>' : p.added === "per_user" ? '<span class="pill">✔ בקטלוג, לפי משתמש</span>' : ""}
      ${p.note ? `<div class="muted small">${esc(p.note)}</div>` : ""}
      ${can("policy") && p.added !== "for_all" ? `<div><button class="link" data-preset="${esc(p.key)}" data-all="1">לכולם</button>${p.added ? "" : `<button class="link" data-preset="${esc(p.key)}" data-all="">רק לקטלוג</button>`}</div>` : ""}
    </div>`).join("");
  $$("[data-preset]").forEach(b => b.onclick = () => run(() => api("POST", `apps/presets/${b.dataset.preset}`, { for_all: !!b.dataset.all }),
    b.dataset.all ? "נוספה לכולם ונשלחה לעמדות" : "נוספה לקטלוג. פותחים אותה למשתמשים בעריכת משתמש").then(loaders.settings));
  // one row per program: a preset adds the same program in several folders (32/64-bit, Office versions)
  const groups = [];
  for (const a of apps) {
    const g = groups.find(x => x.name === a.name && x.kind === a.kind && x.for_all === a.for_all);
    if (g) g.items.push(a); else groups.push({ name: a.name, kind: a.kind, for_all: a.for_all, items: [a] });
  }
  $("#app-table").innerHTML = table([["שם", g => `<b>${esc(g.name)}</b>`],
    ["נתיב", g => g.items.length === 1
      ? `<span class="ltr small">${esc(g.items[0].path)}</span>${g.items[0].sha256 ? ' <span class="pill">🔒 hash</span>' : ""}`
      : `<details><summary class="small">${g.items.length} נתיבים אפשריים (כל עמדה משתמשת במה שמותקן אצלה)</summary>${g.items.map(a => `<div class="ltr small">${esc(a.path)}</div>`).join("")}</details>`],
    ["סוג", g => g.kind === "system" ? '<span class="pill">מערכת — עולה לבד</span>' : "בתפריט"],
    ["", g => g.for_all ? "פתוחה לכולם" : '<span class="muted">לפי משתמש</span>'],
    ["", g => can("policy") ? (g.items.length === 1 ? `<button class="link" data-appedit="${g.items[0].id}">עריכה</button>` : "") +
      `<button class="link danger" data-appdel="${g.items.map(a => a.id).join(",")}">מחיקה</button>` : ""]], groups, "אין תוכנות — הכל חסום");
  $$("[data-appedit]").forEach(b => b.onclick = () => editApp(apps.find(a => a.id === +b.dataset.appedit)));
  $$("[data-appdel]").forEach(b => b.onclick = () => run(async () => { for (const id of b.dataset.appdel.split(",")) await api("DELETE", `apps/${id}`); }, "נמחקה").then(loaders.settings));
  $("#exit-scope").innerHTML = `<option value="*">סיסמת שרת — כל העמדות</option>` +
    sts.map(x => `<option value="${esc(x.StationID)}">סיסמת שרת — עמדה ${esc(x.StationID)} בלבד</option>`).join("") +
    sts.map(x => `<option value="local:${esc(x.StationID)}">הסיסמה המקומית של עמדה ${esc(x.StationID)}</option>`).join("");
  const scopeName = sc => sc === "*" ? "סיסמת שרת — כל העמדות" : sc.startsWith("local:") ? `מקומית — עמדה ${esc(sc.slice(6))}` : `סיסמת שרת — עמדה ${esc(sc)}`;
  const src = { admin: "לוח הניהול", station: "בעמדה עצמה" };
  $("#exit-table").innerHTML = table([["סיסמה", e => scopeName(e.scope)], ["עודכן", e => fmtTime(e.set_at)], ["מקור", e => src[e.source] || esc(e.source)], ["על ידי", e => esc(e.set_by)],
    ["", e => e.scope !== "*" && can("exit_password") ? `<button class="link" data-exclear="${esc(e.scope)}">${e.scope.startsWith("local:") ? "מחיקה" : "חזרה לסיסמה הכללית"}</button>` : ""]], exits, "לא הוגדרה סיסמה — אי אפשר לצאת מהקיוסק");
  $$("[data-exclear]").forEach(b => b.onclick = () => run(() => api("DELETE", `exit-password/${encodeURIComponent(b.dataset.exclear)}`), "עודכן").then(loaders.settings));
};
function editApp(a) {
  dialog(a ? `עריכה — ${a.name}` : "תוכנה חדשה", [
    { name: "name", label: "שם (כפי שיוצג במשגר)", value: a ? a.name : "", required: true },
    { name: "path", label: "נתיב מלא לקובץ ה-EXE", value: a ? a.path : "", required: true, ltr: true, placeholder: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" },
    { name: "sha256", label: "SHA-256 (לא חובה)", value: a ? a.sha256 : "", ltr: true, hint: "עם hash: רק הקובץ המדויק הזה מותר. שימו לב שעדכון של התוכנה משנה את ה-hash." },
    { name: "kind", label: "סוג", type: "select", value: a ? a.kind : "app", options: [["app", "בתפריט — המשתמש מפעיל אותה"], ["system", "מערכת — לא מוצגת, עולה לבד בעמדה"]] },
    { name: "for_all", label: "פתוחה לכל המשתמשים", type: "checkbox", value: a ? a.for_all : false },
  ], async v => {
    const body = { name: v.name, path: v.path.trim(), sha256: v.sha256.trim(), for_all: v.for_all, kind: v.kind };
    if (a) await api("PUT", `apps/${a.id}`, body); else await api("POST", "apps", body);
    toast("נשמר ונשלח לעמדות"); loaders.settings();
  });
}
$("#btn-add-app").onclick = () => editApp(null);
$$(".btn-save-settings").forEach(b => b.onclick = () => {
  const settings = {}; // only this page's fields
  $$("[data-set]", b.closest(".tabpane")).forEach(i => settings[i.dataset.set] = i.value.trim());
  run(() => api("PUT", "settings", { settings }), "ההגדרות נשמרו");
});
$("#exit-form").onsubmit = ev => {
  ev.preventDefault();
  const f = ev.target;
  run(() => api("PUT", "exit-password", { scope: f.scope.value, password: f.password.value }), "הסיסמה נשמרה ונשלחה לעמדות")
    .then(() => { f.password.value = ""; loaders.settings(); });
};

// ---------- alerts ----------
async function refreshAlertCount(list) {
  try {
    const a = list || await api("GET", "alerts");
    const n = (a || []).filter(x => !x.Acked).length;
    $("#alert-count").textContent = n; $("#alert-count").classList.toggle("hidden", !n);
  } catch { }
}
loaders.alerts = async () => {
  const all = $("#alerts-all").checked;
  const a = await api("GET", "alerts" + (all ? "?all=1" : ""));
  const sev = { info: "מידע", warning: "אזהרה", critical: "חמור" };
  $("#alert-table").innerHTML = table([["זמן", e => fmtTime(e.TS)], ["עמדה", e => esc(e.StationID)], ["חומרה", e => `<span class="pill ${esc(e.Severity)}">${sev[e.Severity] || esc(e.Severity)}</span>`],
    ["סוג", e => ALERT[e.Kind] || esc(e.Kind)], ["פרטים", e => `<span class="ltr small">${esc(e.Details)}</span>`],
    ["", e => !e.Acked && can("commands") ? `<button class="link" data-ack="${e.ID}">טופל</button>` : (e.Acked ? '<span class="muted">טופל</span>' : "")]], a, "אין התראות פתוחות");
  $$("[data-ack]").forEach(b => b.onclick = () => run(() => api("POST", `alerts/${b.dataset.ack}/ack`)).then(() => { loaders.alerts(); refreshAlertCount(); }));
  refreshAlertCount();
};
$("#alerts-all").onchange = () => loaders.alerts();

// ---------- audit ----------
let auditRows = [];
loaders.audit = async (more) => {
  if (!more) { auditRows = []; state.auditBefore = 0; }
  const rows = await api("GET", "audit" + (state.auditBefore ? `?before=${state.auditBefore}` : "")) || [];
  auditRows = auditRows.concat(rows);
  if (rows.length) state.auditBefore = rows[rows.length - 1].ID;
  $("#btn-audit-more").disabled = rows.length < 200;
  $("#audit-table").innerHTML = table([["#", e => e.ID], ["זמן", e => fmtTime(e.TS)], ["מי", e => `${esc(e.ActorType)} ${esc(e.ActorID)}`], ["פעולה", e => `<span class="ltr">${esc(e.Action)}</span>`],
    ["יעד", e => `<span class="ltr">${esc(e.Target)}</span>`], ["פרטים", e => `<span class="ltr small">${esc(e.Details === "{}" ? "" : e.Details)}</span>`], ["IP", e => `<span class="ltr">${esc(e.SourceIP)}</span>`]], auditRows, "היומן ריק");
};
$("#btn-audit-more").onclick = () => loaders.audit(true);
$("#btn-verify").onclick = () => run(async () => {
  const r = await api("GET", "audit/verify");
  const mm = (r.balance_mismatches || []).length;
  $("#verify-result").textContent = r.ok ? `✔ היומן תקין (${r.rows} רשומות)${mm ? ` — אבל ${mm} יתרות לא תואמות ליומן התנועות!` : ", כל היתרות תואמות"}` : `✘ היומן נפגע ברשומה ${r.broken_at}: ${r.reason}`;
  $("#verify-result").className = r.ok && !mm ? "" : "error";
});

// ---------- admins ----------
loaders.admins = async () => {
  const as = await api("GET", "admins");
  $("#admin-table").innerHTML = table([["שם", a => `<b>${esc(a.username)}</b>${a.disabled ? ' <span class="pill">מושבת</span>' : ""}`], ["שם תצוגה (מה שהמשתמשים רואים)", a => esc(a.display_name)], ["תפקיד", a => ROLE[a.role] || esc(a.role)],
    ["אימות דו-שלבי", a => a.two_fa_off ? '<span class="pill warning">כובה על ידו</span>' : a.two_fa ? "✔" : "—"], ["IP מורשים", a => `<span class="ltr">${esc(a.allowed_ips || "הכל")}</span>`], ["כניסה אחרונה", a => fmtTime(a.last_login)],
    ["", a => `<button class="link" data-aedit="${a.id}">עריכה</button><button class="link" data-a2fa="${a.id}">איפוס אימות</button>` +
      (me && me.role === "SuperAdmin" && a.id !== me.id ? `<button class="link" data-apw="${a.id}">סיסמה חדשה</button>` : "") +
      (me && me.role === "SuperAdmin" && a.id !== me.id ? (a.two_fa_off ? `<button class="link" data-a2fon="${a.id}">החזרת אימות דו-שלבי</button>` : `<button class="link danger" data-a2foff="${a.id}">ביטול אימות דו-שלבי</button>`) : "")]], as);
  $$("[data-apw]").forEach(b => b.onclick = () => {
    const ad = as.find(x => x.id === +b.dataset.apw);
    dialog(`סיסמה חדשה — ${ad.username}`, [
      { html: "<p class=\"muted small\">את הסיסמה הקיימת אי אפשר לראות. הסיסמה החדשה מחליפה אותה, וכל ההתחברויות הפתוחות של המנהל ינותקו.</p>" },
      { name: "password", label: "סיסמה חדשה (10 תווים לפחות)", type: "password", required: true },
      { name: "again", label: "שוב, לאימות", type: "password", required: true }],
      async v => {
        if (v.password !== v.again) throw new Error("הסיסמאות לא זהות");
        await api("POST", `admins/${ad.id}/password`, { password: v.password });
        toast("הסיסמה הוחלפה");
      }, "החלפה");
  });
  $$("[data-a2foff]").forEach(b => b.onclick = () => dialog("ביטול אימות דו-שלבי", [{ html: "<p>המנהל ייכנס מעכשיו רק בשם משתמש וסיסמה, בלי קוד מהאפליקציה. אפשר להחזיר בכל רגע. נרשם ביומן.</p>" }],
    async () => { await api("POST", `admins/${b.dataset.a2foff}/2fa-off`, { off: true }); toast("האימות הדו-שלבי בוטל למנהל"); loaders.admins(); }, "ביטול האימות"));
  $$("[data-a2fon]").forEach(b => b.onclick = () => run(() => api("POST", `admins/${b.dataset.a2fon}/2fa-off`, { off: false }), "בכניסה הבאה המנהל יגדיר שוב את האפליקציה").then(loaders.admins));
  $$("[data-aedit]").forEach(b => b.onclick = () => {
    const a = as.find(x => x.id === +b.dataset.aedit);
    dialog(`עריכה — ${a.username}`, [
      { name: "display_name", label: "שם תצוגה — מה שהמשתמשים בעמדות רואים (למשל מנהל 1). את השם האמיתי רואים רק בלוח", value: a.display_name },
      { name: "role", label: "תפקיד", type: "select", value: a.role, options: Object.entries(ROLE) },
      { name: "allowed_ips", label: "כתובות מורשות (ריק = הכל)", value: a.allowed_ips, ltr: true, placeholder: "192.168.1.0/24, 10.0.0.5" },
      { name: "disabled", label: "מושבת", type: "checkbox", value: a.disabled }],
      async v => { await api("PUT", `admins/${a.id}`, v); toast("נשמר"); loaders.admins(); });
  });
  $$("[data-a2fa]").forEach(b => b.onclick = () => dialog("איפוס אימות דו-שלבי", [{ html: "<p>בכניסה הבאה המנהל יגדיר את אפליקציית האימות מחדש. כל ההתחברויות הפתוחות שלו ינותקו.</p>" }],
    async () => { await api("POST", `admins/${b.dataset.a2fa}/reset-2fa`); toast("אופס"); loaders.admins(); }, "איפוס"));
};
$("#btn-add-admin").onclick = () => dialog("מנהל חדש", [
  { name: "username", label: "שם משתמש", required: true, ltr: true }, { name: "password", label: "סיסמה (10 תווים לפחות)", type: "password", required: true },
  { name: "role", label: "תפקיד", type: "select", value: "Operator", options: Object.entries(ROLE) },
  { name: "allowed_ips", label: "כתובות מורשות (ריק = הכל)", ltr: true }],
  async v => { await api("POST", "admins", v); toast("נוסף"); loaders.admins(); });

// ---------- updates ----------
loaders.updates = async () => {
  const u = await api("GET", "updates");
  let srv = `גרסת השרת: <b class="ltr">${esc(u.server_version)}</b>`;
  if (u.server_ready) {
    srv += `<br>✔ גרסה <b class="ltr">${esc(u.server_ready)}</b> הורדה ומוכנה להתקנה על השרת` +
      (can("settings") ? ` <button class="link" data-srvupd="${esc(u.server_ready)}">עדכון השרת עכשיו</button>` : "") +
      (u.server_auto_update ? `<br><span class="muted small">העדכון האוטומטי יתקין אותה לבד כשאין משתמשים מחוברים (או בלילה)</span>` : "");
  } else if (u.remote_newer) {
    srv += `<br>⬆ יש גרסה חדשה ב-GitHub: <b class="ltr">${esc(u.remote_newer)}</b>` +
      (can("settings") ? ` <button class="primary" data-dlinstall="${esc(u.remote_newer)}">הורדה והתקנה על השרת</button> <button class="link" data-dl="${esc(u.remote_newer)}">רק הורדה</button>` : "");
  } else if (u.remote_checked) {
    srv += `<br><span class="muted small">השרת מעודכן (נבדק ב-${new Date(u.remote_checked * 1000).toLocaleString("he-IL")})</span>`;
  }
  if (u.station_latest) srv += `<br>גרסת העמדות האחרונה: <b class="ltr">${esc(u.station_latest)}</b> <span class="muted small">(מספר נפרד: מתעדכן רק כשתוכנת העמדה משתנה)</span>`;
  srv += `<br><span class="muted small">עדכון אוטומטי לשרת: ${u.server_auto_update ? "פעיל" : "כבוי"} · לכל העמדות: ${u.auto_update ? "פעיל — עמדות פנויות מתעדכנות אחת אחרי השנייה" : "כבוי"}${(u.stations || []).some(x => x.auto_mode) ? " · יש עמדות עם הגדרה משלהן" : ""}</span>`;
  $("#upd-server").innerHTML = srv;
  $("#upd-token-state").textContent = u.token_set ? "✔ טוקן שמור" : "אין טוקן";
  state.updDownloaded = u.downloaded || []; state.updServer = u.server_version;
  const rel = v => { const c = cmpVer(v, u.server_version); return c === 0 ? "current" : c > 0 ? "newer" : c < 0 ? "older" : ""; };
  state.stationLatest = u.station_latest;
  $("#upd-downloaded").innerHTML = table([["גרסה", v => `<b class="ltr">${esc(v)}</b>` + (u.station_of && u.station_of[v] && u.station_of[v] !== v ? `<div class="muted small">עמדות: <span class="ltr">${esc(u.station_of[v])}</span></div>` : "")],
    ["שרת", v => ({ current: '<span class="pill success">רצה עכשיו בשרת</span>', newer: '<span class="pill warning">חדשה יותר מהשרת</span>', older: '<span class="muted small">ישנה יותר</span>' })[rel(v)] || ""],
    ["", v => (can("settings") && rel(v) !== "current" ? `<button class="${rel(v) === "newer" ? "primary" : "link"}" data-srvupd="${esc(v)}">התקנה על השרת</button> ` : "") +
      (can("power") ? `<button class="link" data-deploy="${esc(v)}">עדכון כל העמדות</button>` : "") +
      (can("settings") && rel(v) === "older" ? `<button class="link danger" data-updrm="${esc(v)}">מחיקה</button>` : "")]], (u.downloaded || []).slice().reverse(), "עוד לא הורדו גרסאות");
  $$("[data-updrm]").forEach(b => b.onclick = () => dialog(`מחיקת גרסה ${b.dataset.updrm} מהשרת`, [{ html: "<p>הקבצים של הגרסה הישנה יימחקו מהשרת. השרת והעמדות ממשיכים לעבוד כרגיל.</p>" }],
    async () => { await api("DELETE", `updates/downloaded/${encodeURIComponent(b.dataset.updrm)}`); toast("נמחקה"); loaders.updates(); }, "מחיקה"));
  const AUTO_MODE = { "": `כמו כל העמדות (${u.auto_update ? "פעיל" : "כבוי"})`, on: "פעיל לעמדה הזו", off: "כבוי לעמדה הזו" };
  $("#upd-stations").innerHTML = table([["עמדה", x => stationTag(x.station_id)], ["גרסה", x => `<span class="ltr">${esc(x.version || "—")}</span>`], ["מצב", x => STATUS[x.status] || esc(x.status)],
    ["עדכון אוטומטי", x => can("settings")
      ? `<select data-automode="${esc(x.station_id)}" aria-label="עדכון אוטומטי לעמדה ${esc(x.station_id)}">${Object.entries(AUTO_MODE).map(([k, t]) => `<option value="${k}"${k === (x.auto_mode || "") ? " selected" : ""}>${esc(t)}</option>`).join("")}</select>`
      : esc(AUTO_MODE[x.auto_mode || ""])]], u.stations, "אין עמדות");
  $$("[data-automode]").forEach(sel => sel.onchange = () => run(() => api("PUT", `updates/stations/${encodeURIComponent(sel.dataset.automode)}/auto`, { mode: sel.value }), "נשמר").then(() => loaders.updates()));
  $$("[data-deploy]").forEach(b => b.onclick = () => dialog(`עדכון העמדות לגרסה ${b.dataset.deploy}`,
    [{ html: "<p>כל עמדה תוריד את הקבצים מהשרת, תבדוק אותם ותתעדכן.</p>" },
     { name: "now", label: "מיד (מפעיל מחדש גם עמדות שיש עליהן משתמש)", type: "checkbox", value: false },
     { html: `<p class="muted small">בלי "מיד": כל עמדה מתעדכנת כשהיא עולה מחדש, בלי לנתק אף אחד.</p>` }],
    async v => { const r = await api("POST", "updates/deploy", { version: b.dataset.deploy, now: v.now }); toast(`נשלח ל-${r.sent} עמדות`); }, "עדכון"));
  bindServerUpdate();
  bindDownloadButtons();
  renderReleases();
  pollUpdProgress();
};
// "0.0.10" vs "0.0.9" by numbers (a "-debug" suffix is ignored); null = not comparable
function cmpVer(a, b) {
  const p = v => { v = String(v || "").trim(); if (/-dev/.test(v)) return null; const m = /^v?(\d+)\.(\d+)\.(\d+)/.exec(v); return m ? m.slice(1).map(Number) : null; };
  const x = p(a), y = p(b);
  if (!x || !y) return null;
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1;
  return 0;
}
function bindServerUpdate() {
  $$("[data-srvupd]").forEach(b => b.onclick = () => dialog(`עדכון השרת לגרסה ${b.dataset.srvupd}`,
    [{ html: "<p>השרת מתקין את הגרסה שכבר הורדה ועולה מחדש. הלוח יתנתק לכמה שניות, והעמדות מתחברות מחדש לבד.</p>" }],
    async () => { await api("POST", "updates/server", { version: b.dataset.srvupd }); toast("השרת מתעדכן ועולה מחדש…"); setTimeout(() => location.reload(), 10000); }, "עדכון"));
  bindDownloadButtons();
}
function bindDownloadButtons() {
  $$("[data-dlinstall]").forEach(b => b.onclick = () => dialog(`עדכון השרת לגרסה ${b.dataset.dlinstall}`,
    [{ html: "<p>השרת יוריד את הגרסה, יבדוק אותה ויתקין אותה על עצמו. בסוף הוא עולה מחדש והלוח מתנתק לכמה שניות. העמדות מתחברות מחדש לבד.</p>" }],
    async () => { await api("POST", "updates/download", { version: b.dataset.dlinstall, install: true }); updWatching = true; pollUpdProgress(); }, "עדכון"));
  $$("[data-dl]").forEach(b => b.onclick = () => run(async () => { b.disabled = true; b.textContent = "מוריד…"; await api("POST", "updates/download", { version: b.dataset.dl }); updWatching = true; }).then(pollUpdProgress).catch(() => pollUpdProgress()));
}
// The download runs in the server: after a refresh, or from another computer,
// the panel shows the same download and how far it got.
const DL_STAGE = { list: "מתחבר ל-GitHub", station: "מוריד את חבילת העמדות", server: "מוריד את קובץ השרת", verify: "בודק את הקבצים", installing: "מתקין על השרת ועולה מחדש…" };
let updPoll = null, updWatching = false, updInstalling = false;
async function pollUpdProgress() {
  clearTimeout(updPoll);
  let p;
  try { p = await api("GET", "updates/progress"); }
  catch { if (updWatching) updPoll = setTimeout(pollUpdProgress, 2000); return; } // the server is restarting: wait for it
  if (updWatching && updInstalling && !p.running) { updInstalling = false; updWatching = false; toast("השרת עודכן"); setTimeout(() => location.reload(), 500); return; }
  updInstalling = p.running && p.stage === "installing";
  const el = $("#upd-progress");
  if (!el) return;
  const mb = b => (b / 1048576).toFixed(1);
  $$("[data-dl],[data-dlinstall]").forEach(b => { b.disabled = p.running; if (p.running && b.dataset.dl === p.version) b.textContent = "מוריד…"; });
  if (p.running) {
    updWatching = true;
    const pct = p.total > 0 ? Math.min(100, Math.floor(p.done * 100 / p.total)) : 0;
    el.innerHTML = `<div class="dlprog"><div>מוריד לשרת את גרסה <b class="ltr">${esc(p.version)}</b> — ${esc(DL_STAGE[p.stage] || "")}${p.total > 0 ? ` <b>${pct}%</b>` : ""}</div>
      <div class="dlbar"><span style="width:${pct}%"></span></div>
      <div class="muted small">${p.total > 0 ? `${mb(p.done)} מתוך ${mb(p.total)} MB` : `${mb(p.done)} MB`} · ההורדה נמשכת גם אם סוגרים או מרעננים את הדף</div></div>`;
    updPoll = setTimeout(pollUpdProgress, 1000);
    return;
  }
  const recent = p.finished && Date.now() / 1000 - p.finished < 600;
  if (p.stage === "failed" && recent) {
    el.innerHTML = `<div class="dlprog failed">ההורדה של גרסה <b class="ltr">${esc(p.version)}</b> נכשלה<div class="muted small ltr">${esc(p.error || "")}</div></div>`;
  } else {
    el.innerHTML = "";
  }
  $$("[data-dl],[data-dlinstall]").forEach(b => { b.disabled = false; });
  $$("[data-dl]").forEach(b => { if (b.textContent === "מוריד…") b.textContent = b.closest("#upd-server") ? "רק הורדה" : "הורדה לשרת"; });
  if (updWatching) {
    updWatching = false;
    if (p.stage === "done") { toast(`גרסה ${p.version} הורדה ונבדקה`); loaders.updates(); }
    else toast("ההורדה נכשלה", true);
  }
}
$("#upd-token-form").onsubmit = ev => {
  ev.preventDefault();
  const f = ev.target;
  run(() => api("PUT", "updates/token", { token: f.token.value }), "הטוקן נשמר").then(() => { f.token.value = ""; loaders.updates(); });
};
// The GitHub list is drawn again whenever the page reloads its data (a
// finished download turns "download" into "already downloaded / install").
function renderReleases() {
  const rels = state.updRels;
  if (!rels) return;
  const have = new Set(state.updDownloaded || []);
  const c = r => cmpVer(r.version, state.updServer);
  $("#upd-releases").innerHTML = table([["גרסה", r => `<b class="ltr">${esc(r.version)}</b>`], ["פורסמה", r => esc((r.published || "").slice(0, 10))],
    ["מצב", r => c(r) === 0 ? '<span class="pill success">רצה עכשיו בשרת</span>' : have.has(r.version) ? '<span class="pill">✔ כבר הורדה לשרת</span>' : ""],
    ["", r => c(r) === 0 ? "" :
      have.has(r.version) ? (c(r) > 0 ? `<button class="primary" data-srvupd="${esc(r.version)}">התקנה על השרת</button>` : "")
        : `<button class="link" data-dl="${esc(r.version)}">הורדה לשרת</button>` + (c(r) > 0 && r.has_server ? ` <button class="link" data-dlinstall="${esc(r.version)}">הורדה והתקנה</button>` : "")]], rels, "אין גרסאות");
  bindServerUpdate();
}
$("#btn-upd-check").onclick = () => run(async () => {
  state.updRels = await api("POST", "updates/check");
  await loaders.updates(); // draws the list with what is already downloaded
});
Object.assign(ERRORS, { scripts_disabled: "הרצת PowerShell כבויה בהגדרות", bad_script: "הסקריפט ריק או ארוך מדי" });
Object.assign(ERRORS, { bad_server: "כתובת שרת לא תקינה (למשל 192.168.1.10:8443)", bad_ip: "IP לא תקין", bad_prefix: "קידומת לא תקינה (אותיות באנגלית, ספרות, - ו-_)" });
Object.assign(ERRORS, { bad_app_path: "נתיב לא תקין: צריך נתיב מלא לקובץ EXE בתוך Program Files או Windows" });
Object.assign(ERRORS, { github_error: "החיבור ל-GitHub נכשל (טוקן?)", download_failed: "ההורדה או הבדיקה נכשלו", download_running: "כבר יש הורדה שרצה עכשיו", not_downloaded: "הגרסה לא הורדה לשרת", bad_version: "גרסה לא תקינה" });

// ---------- websites ----------
loaders.sites = async () => {
  const [sites, blocked] = await Promise.all([api("GET", "sites"), api("GET", `sites/blocked?days=${$("#blocked-days").value}`)]);
  $("#site-table").innerHTML = table([["אתר", x => `<b class="ltr">${esc(x.domain)}</b>`], ["הערה", x => esc(x.note)],
    ["", x => x.for_all ? "לכולם" : '<span class="muted">לפי משתמש</span>'],
    ["", x => can("policy") ? `<button class="link" data-sedit2="${x.id}">עריכה</button><button class="link danger" data-sdel="${x.id}">מחיקה</button>` : ""]], sites, "אין אתרים מותרים — אין גלישה בכלל");
  $$("[data-sedit2]").forEach(b => b.onclick = () => editSite(sites.find(x => x.id === +b.dataset.sedit2)));
  $$("[data-sdel]").forEach(b => b.onclick = () => run(() => api("DELETE", `sites/${b.dataset.sdel}`), "נמחק").then(loaders.sites));
  $("#blocked-table").innerHTML = table([["אתר", x => `<span class="ltr">${esc(x.host)}</span>`], ["ניסיונות", x => x.count], ["משתמשים", x => x.users], ["אחרון", x => fmtTime(x.last)],
    ["", x => can("policy") ? `<button class="link" data-approve="${esc(x.host)}">אשר לכולם</button><button class="link" data-approve1="${esc(x.host)}">אשר לפי משתמש</button>` : ""]], blocked, "לא נחסמו אתרים");
  $$("[data-approve]").forEach(b => b.onclick = () => run(() => api("POST", "sites", { domain: b.dataset.approve, for_all: true }), "נוסף לכולם").then(loaders.sites));
  $$("[data-approve1]").forEach(b => b.onclick = () => run(() => api("POST", "sites", { domain: b.dataset.approve1, for_all: false }), "נוסף — פתחו אותו למשתמשים בעריכת משתמש").then(loaders.sites));
};
$("#blocked-days").onchange = () => loaders.sites();
function editSite(x) {
  dialog(x ? `עריכה — ${x.domain}` : "אתר חדש", [
    { name: "domain", label: "כתובת האתר", value: x ? x.domain : "", required: true, ltr: true, placeholder: "wikipedia.org" },
    { name: "note", label: "הערה", value: x ? x.note : "" },
    { name: "for_all", label: "פתוח לכל המשתמשים", type: "checkbox", value: x ? x.for_all : true },
  ], async v => {
    const body = { domain: v.domain, note: v.note, for_all: v.for_all };
    if (x) await api("PUT", `sites/${x.id}`, body); else await api("POST", "sites", body);
    toast("נשמר ונשלח לעמדות"); loaders.sites();
  });
}
$("#btn-add-site").onclick = () => editSite(null);

// ---------- reports ----------
const REP_COLS = {
  users: [["שם", r => esc(r.name)], ["ת.ז.", r => `<span class="ltr">${esc(r.national_id)}</span>`], ["כניסות", r => r.sessions], ["זמן", r => fmtDur(r.seconds)], ["עלות", r => fmtMoney(r.cost_agorot)], ["שימוש אחרון", r => fmtTime(r.last_session)]],
  stations: [["עמדה", r => esc(r.station_id)], ["שם", r => esc(r.name)], ["כניסות", r => r.sessions], ["זמן", r => fmtDur(r.seconds)], ["משתמשים שונים", r => r.users]],
  hours: [["שעה", r => `${String(r.hour).padStart(2, "0")}:00`], ["זמן כולל", r => fmtDur(r.seconds)], ["עמדות תפוסות בממוצע", r => `${r.avg_stations.toFixed(1)} <span class="bar" style="width:${Math.min(100, r.avg_stations * 8)}px"></span>`]],
  apps: [["תוכנה", r => esc(r.app_name)], ["נתיב", r => `<span class="ltr small">${esc(r.path)}</span>`], ["פעמים", r => r.count], ["משתמשים", r => r.users], ["אחרון", r => fmtTime(r.last)]],
  sites: [["אתר", r => `<span class="ltr">${esc(r.host)}</span>`], ["ניסיונות", r => r.count], ["עמדות", r => r.stations], ["משתמשים", r => r.users], ["אחרון", r => fmtTime(r.last)]],
};
function repQuery() {
  const q = new URLSearchParams();
  if ($("#rep-from").value) q.set("from", $("#rep-from").value);
  if ($("#rep-to").value) q.set("to", $("#rep-to").value);
  return q;
}
loaders.reports = async () => {
  if (!$("#rep-from").value) {
    const d = new Date(), f = new Date(Date.now() - 30 * 86400000);
    const iso = x => `${x.getFullYear()}-${pad(x.getMonth() + 1)}-${pad(x.getDate())}`;
    $("#rep-from").value = iso(f); $("#rep-to").value = iso(d);
  }
  const k = $("#rep-kind").value;
  const rows = await api("GET", `reports/${k}?${repQuery()}`);
  $("#rep-out").innerHTML = table(REP_COLS[k], rows, "אין נתונים בתקופה הזו");
};
$("#btn-rep").onclick = () => loaders.reports().catch(e => toast(e.message, true));
$("#rep-kind").onchange = () => loaders.reports().catch(e => toast(e.message, true));
$("#btn-rep-csv").onclick = () => { const q = repQuery(); q.set("format", "csv"); location.href = `${API}reports/${$("#rep-kind").value}?${q}`; };

// ---------- server & backup ----------
const fmtBytes = b => b >= 1 << 30 ? (b / (1 << 30)).toFixed(1) + " GB" : b >= 1 << 20 ? (b / (1 << 20)).toFixed(1) + " MB" : Math.round(b / 1024) + " KB";
loaders.server = async () => {
  const h = await api("GET", "server");
  const days = Math.floor(h.uptime_sec / 86400), hrs = Math.floor(h.uptime_sec % 86400 / 3600);
  const lowDisk = h.disk_total && h.disk_free < 2 * (1 << 30);
  const oldBackup = !h.last_backup || Date.now() / 1000 - h.last_backup > 2 * 86400;
  $("#srv-health").innerHTML = table([["", r => r[0]], ["", r => r[1]]], [
    ["גרסה", `<span class="ltr">${esc(h.version)}</span>`],
    ["פועל מזה", `${days} ימים ו-${hrs} שעות`],
    ["עמדות מחוברות", `${h.stations_online} מתוך ${h.stations_total}`],
    ["מקום פנוי בדיסק", `<span class="${lowDisk ? "error" : ""}">${fmtBytes(h.disk_free)} מתוך ${fmtBytes(h.disk_total)}</span>`],
    ["מסד הנתונים", fmtBytes(h.db_size)],
    ["צילומי מסך", fmtBytes(h.screenshots_size)],
    ["קבצי עדכון", fmtBytes(h.updates_size)],
    ["גיבוי אחרון", `<span class="${oldBackup ? "error" : ""}">${h.last_backup ? fmtTime(h.last_backup) : "עוד לא בוצע"}</span>`],
    ["עותק אחרון ב-Drive", h.offsite_dir ? (h.last_offsite ? fmtTime(h.last_offsite) : '<span class="error">עוד לא</span>') : '<span class="muted">לא הוגדרה תיקייה</span>'],
    ["תיקיית נתונים", `<span class="ltr small">${esc(h.data_dir)}</span>`],
    ["תיקיית גיבוי", `<span class="ltr small">${esc(h.backup_dir)}</span>`],
  ]);
  $("#backup-pw-state").textContent = h.backup_password_set ? "✔ סיסמה שמורה" : "אין סיסמה";
  $("#backup-table").innerHTML = table([["קובץ", f => `<span class="ltr small">${esc(f.name)}</span>`], ["גודל", f => fmtBytes(f.size)], ["זמן", f => fmtTime(f.taken)]], h.backups, "אין גיבויים עדיין");
};
$("#btn-backup-now").onclick = () => run(async () => {
  const r = await api("POST", "server/backup");
  if (r.warning) toast("הגיבוי המקומי נשמר, אבל: " + r.warning, true); else toast("הגיבוי נשמר");
  loaders.server();
});
$("#backup-pw-form").onsubmit = ev => {
  ev.preventDefault();
  const f = ev.target;
  run(() => api("PUT", "server/backup-password", { password: f.password.value }), "הסיסמה נשמרה").then(() => { f.password.value = ""; loaders.server(); });
};
$("#smtp-pw-form").onsubmit = ev => {
  ev.preventDefault();
  const f = ev.target;
  run(() => api("PUT", "alerts-config/smtp-password", { password: f.password.value }), "נשמר").then(() => { f.password.value = ""; });
};
$("#btn-alert-test").onclick = async () => {
  try { await api("POST", "alerts-config/test"); toast("התראת הבדיקה נשלחה"); }
  catch (e) { toast("השליחה נכשלה — בדקו את הגדרות המייל / Webhook", true); }
};
Object.assign(ERRORS, { bad_domain: "כתובת אתר לא תקינה", backup_failed: "הגיבוי נכשל", unknown_report: "דוח לא מוכר" });

// ---------- boot ----------
start().catch(() => showLogin());

loaders.programs = loaders.limits = loaders.kiosk = loaders.explorer = Object.assign(() => settingsPage(), { withSettings: true });

// the updates page refreshes itself (a download that finished, an automatic one, another admin)
setInterval(() => {
  if ((location.hash.slice(1) || "overview") === "updates" && !$("#app").classList.contains("hidden") && !document.querySelector("dialog[open]")) loaders.updates().catch(() => { });
}, 15000);

// display mode: automatic (like Windows) / light / dark, remembered in this browser
const THEMES = [["auto", "🌓 אוטומטי"], ["light", "☀️ בהיר"], ["dark", "🌙 כהה"]];
function applyTheme(t) {
  if (t === "light" || t === "dark") document.documentElement.dataset.theme = t; else delete document.documentElement.dataset.theme;
  const b = $("#btn-theme"); if (b) b.textContent = (THEMES.find(x => x[0] === t) || THEMES[0])[1];
}
let theme = "auto";
try { theme = localStorage.getItem("theme") || "auto"; } catch { }
applyTheme(theme);
$("#btn-theme").onclick = () => {
  theme = THEMES[(THEMES.findIndex(x => x[0] === theme) + 1) % THEMES.length][0];
  try { localStorage.setItem("theme", theme); } catch { }
  applyTheme(theme);
};

// lock the station's own mouse and keyboard for a while (remote control keeps working)
function lockText(l) {
  if (!l) return "";
  if (l.while_remote) return "כל זמן שיש שליטה מרחוק";
  return "עד " + new Date(l.until * 1000).toLocaleTimeString("he-IL", { hour: "2-digit", minute: "2-digit" });
}
function sendLockInput(station, minutes, whileRemote) {
  return api("POST", "commands", { station_ids: [station], type: "LockInput", params: whileRemote ? { while_remote: true } : { minutes } }).then(res => {
    if (res[0] && res[0].error) { toast("לא נשלח: " + res[0].error, true); return false; }
    toast(minutes || whileRemote ? "העכבר והמקלדת בעמדה נעולים" : "העכבר והמקלדת בעמדה שוחררו");
    return true;
  }).catch(e => { toast(e.message, true); return false; });
}
// lock the station's own mouse and keyboard for a while (remote control keeps working);
// on a lock that runs, the chosen time replaces the old one (longer or shorter)
function lockInputDialog(what, send, again) {
  dialog(again ? `זמן נעילה חדש — ${what}` : `נעילת עכבר ומקלדת — ${what}`, [
    { name: "minutes", label: again ? "מעכשיו, למשך:" : "לכמה זמן?", type: "select", value: "15",
      options: [["5", "5 דקות"], ["15", "רבע שעה"], ["30", "חצי שעה"], ["60", "שעה"], ["120", "שעתיים"], ["240", "4 שעות"]] },
    { html: `<p class="muted small">מי שיושב בעמדה לא יוכל להזיז את העכבר או להקליד, ויראה הודעה על כך. אתה ממשיך לשלוט מ"מסך חי". בסוף הזמן זה משתחרר לבד, ואפשר לשחרר קודם.</p>` }],
    v => send(+v.minutes), again ? "קביעה" : "נעילה");
}

// images come scrambled (see writeScrambled on the server): back to a JPEG here
async function unscramble(res) {
  const o = await res.json(); // {k: key, d: base64} — see writeScrambled on the server
  const bin = atob(o.d || "");
  const b = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i) ^ (o.k || 0);
  return new Blob([b], { type: "image/jpeg" });
}
// screenshots in a dialog: loaded through fetch so a filter on the way can't swap them
const shotObserver = new MutationObserver(() => {
  $$("img[data-shotimg]:not([src])").forEach(async img => {
    img.src = "data:,";
    try {
      const res = await fetch(`${API}screenshots/${img.dataset.shotimg}/image?enc=1`, { credentials: "same-origin" });
      const url = URL.createObjectURL(await unscramble(res));
      img.src = url;
      const a = img.closest("a");
      if (a) a.onclick = e => { e.preventDefault(); window.open(url, "_blank"); };
    } catch { }
  });
});
shotObserver.observe(document.body, { childList: true, subtree: true });
