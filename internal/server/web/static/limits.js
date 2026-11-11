// Limits for everyone / by group / by user, opening hours, programs by group,
// temporary programs and programs for many users at once.
// Loaded after app.js (shares its helpers: api, dialog, table, esc, toast, run, can, state, loaders).
"use strict";

const DAYS = ["ראשון", "שני", "שלישי", "רביעי", "חמישי", "שישי", "שבת"];

// quotas in the forms: empty = default (group / general), 0 = no quota, else minutes
const qIn = s => s == null ? "" : s < 0 ? "0" : String(Math.round(s / 60));
const qOut = v => v === "" || v == null ? null : +v === 0 ? -1 : Math.round(+v * 60);
// money in ₪: empty = default, else agorot
const agIn = a => a == null ? "" : String(a / 100);
const agOut = v => v === "" || v == null ? null : Math.round(+v * 100);
const minIn = s => s == null ? "" : String(Math.round(s / 60));
const minOut = v => v === "" || v == null ? null : Math.round(+v * 60);

// ---------- opening hours editor ----------
// value: null/"" = inherit, "always", or JSON windows
function hoursHtml(prefix, value, inheritLabel) {
  let mode = !value ? (inheritLabel ? "inherit" : "always") : value === "always" ? "always" : "custom";
  let ws = [];
  try { if (mode === "custom") ws = JSON.parse(value); } catch { mode = inheritLabel ? "inherit" : "always"; }
  const day = d => ws.find(w => (w.days || []).includes(d));
  const opts = [...(inheritLabel ? [["inherit", inheritLabel]] : []), ["always", "פתוח תמיד (בלי שעות סגירה)"], ["custom", "לפי השעות בטבלה"]];
  return `<fieldset class="hours"><legend>שעות פתיחה</legend>
    <label>מצב<select name="${prefix}_mode">${opts.map(o => `<option value="${o[0]}" ${o[0] === mode ? "selected" : ""}>${o[1]}</option>`).join("")}</select></label>
    <table class="hgrid"><tr><th>יום</th><th>פתוח</th><th>מ-</th><th>עד</th></tr>
    ${DAYS.map((n, d) => { const w = day(d); return `<tr><td>${n}</td>
      <td><input type="checkbox" name="${prefix}_on${d}" ${w || (mode !== "custom" && d < 5) ? "checked" : ""}></td>
      <td><input type="time" name="${prefix}_from${d}" value="${w ? w.from : "08:00"}"></td>
      <td><input type="time" name="${prefix}_to${d}" value="${w ? (w.to === "24:00" ? "23:59" : w.to) : "22:00"}"></td></tr>`; }).join("")}
    </table><p class="muted small">הטבלה חלה רק כשבוחרים "לפי השעות בטבלה". מי שבתוך סשן מקבל התראה ומנותק בשעת הסגירה, ובשעות הסגורות אי אפשר להיכנס.</p></fieldset>`;
}
function hoursRead(prefix, v) {
  const mode = v[prefix + "_mode"];
  if (mode === "inherit") return null;
  if (mode === "always") return "always";
  const ws = [];
  for (let d = 0; d < 7; d++) {
    if (!v[prefix + "_on" + d]) continue;
    let from = v[prefix + "_from" + d] || "00:00", to = v[prefix + "_to" + d] || "23:59";
    if (to === "23:59") to = "24:00";
    if (to <= from) throw new Error(`יום ${DAYS[d]}: שעת הסגירה לפני שעת הפתיחה`);
    const same = ws.find(w => w.from === from && w.to === to);
    if (same) same.days.push(d); else ws.push({ days: [d], from, to });
  }
  return JSON.stringify(ws);
}
const hoursText = h => {
  if (!h) return "";
  if (h === "always") return "פתוח תמיד";
  const L = ["א", "ב", "ג", "ד", "ה", "ו", "ש"];
  try { return JSON.parse(h).map(w => `${w.days.map(d => L[d] + "'").join(" ")} ${w.from}–${w.to}`).join(" · ") || "סגור"; } catch { return ""; }
};

// ---------- limit fields shared by groups and users ----------
function limitFields(o, inherit) {
  const ph = inherit ? "ברירת מחדל" : "ללא";
  return [
    { html: `<div class="row2">` },
    { name: "qd", label: "מכסה יומית (דקות)", type: "number", min: 0, value: qIn(o.quota_daily_sec), placeholder: ph },
    { name: "qw", label: "מכסה שבועית (דקות)", type: "number", min: 0, value: qIn(o.quota_weekly_sec), placeholder: ph },
    { name: "qm", label: "מכסה חודשית (דקות)", type: "number", min: 0, value: qIn(o.quota_monthly_sec), placeholder: ph },
    { name: "qt", label: "מכסה כוללת (דקות)", type: "number", min: 0, value: qIn(o.quota_total_sec), placeholder: ph },
    { html: `</div><p class="muted small">ריק = ${inherit} · 0 = ללא מכסה</p><div class="row2">` },
    { name: "debt", label: "מינוס מרבי (₪)", type: "number", min: 0, step: "0.01", value: agIn(o.max_debt_agorot), placeholder: ph, hint: "כמה הקרדיט יכול לרדת מתחת ל-0. ריק = " + inherit },
    { name: "lm", label: "זמן מרבי באזור האישי (דקות)", type: "number", min: 0, value: minIn(o.lobby_max_sec), placeholder: ph, hint: "0 = ללא הגבלה" },
    { html: `</div>` },
  ];
}
const limitBody = v => ({ quota_daily_sec: qOut(v.qd), quota_weekly_sec: qOut(v.qw), quota_monthly_sec: qOut(v.qm), quota_total_sec: qOut(v.qt),
  max_debt_agorot: agOut(v.debt), lobby_max_sec: minOut(v.lm) });

// ---------- groups ----------
async function renderGroups() {
  const el = $("#group-table");
  if (!el) return;
  const sum = g => [g.quota_daily_sec != null && `יומי ${g.quota_daily_sec < 0 ? "ללא" : fmtDur(g.quota_daily_sec)}`,
    g.quota_weekly_sec != null && `שבועי ${g.quota_weekly_sec < 0 ? "ללא" : fmtDur(g.quota_weekly_sec)}`,
    g.max_debt_agorot != null && `מינוס ${fmtMoney(g.max_debt_agorot)}`, hoursText(g.hours_json)].filter(Boolean).join(" · ");
  el.innerHTML = table([["קבוצה", g => `<b>${esc(g.Name)}</b>`], ["חברים", g => g.members], ["הגדרות מיוחדות", g => esc(sum(g)) || '<span class="muted">כמו כולם</span>'],
    ["", g => can("policy") ? `<button class="link" data-gedit="${g.ID}">עריכה</button><button class="link danger" data-gdel="${g.ID}">מחיקה</button>` : ""]],
    state.groups, "אין קבוצות. קבוצה מאפשרת לתת לכמה משתמשים יחד מכסות, שעות, תוכנות ואתרים");
  $$("[data-gedit]").forEach(b => b.onclick = () => editGroup(state.groups.find(g => g.ID === +b.dataset.gedit)));
  $$("[data-gdel]").forEach(b => b.onclick = () => {
    const g = state.groups.find(x => x.ID === +b.dataset.gdel);
    dialog(`מחיקת קבוצה — ${g.Name}`, [{ html: `<p>${g.members} המשתמשים בקבוצה יישארו, בלי קבוצה.</p>` }],
      async () => { await api("DELETE", `groups/${g.ID}`); toast("נמחקה"); loaders.users(); }, "מחיקה");
  });
}
async function editGroup(g) {
  const [apps, sites, gApps, gSites] = await Promise.all([api("GET", "apps"), api("GET", "sites"), api("GET", `groups/${g.ID}/apps`), api("GET", `groups/${g.ID}/sites`)]);
  const ownApps = apps.filter(a => !a.for_all && a.kind !== "system");
  const ownSites = sites.filter(s => !s.for_all);
  const uniq = [];
  for (const a of ownApps) if (!uniq.find(x => x.name === a.name)) uniq.push(a);
  const pick = `<fieldset class="apps-pick"><legend>תוכנות לכל חברי הקבוצה</legend>${uniq.length ? uniq.map(a =>
    `<label class="check"><input type="checkbox" name="gapp_${esc(a.name)}" ${ownApps.filter(x => x.name === a.name).some(x => gApps.includes(x.id)) ? "checked" : ""}> ${esc(a.name)}</label>`).join("")
    : `<p class="muted small">אין בקטלוג תוכנות שנפתחות לפי משתמש</p>`}</fieldset>
    <fieldset class="apps-pick"><legend>אתרים לכל חברי הקבוצה</legend>${ownSites.length ? ownSites.map(s =>
      `<label class="check"><input type="checkbox" name="gsite_${s.id}" ${gSites.includes(s.id) ? "checked" : ""}> <span class="ltr">${esc(s.domain)}</span></label>`).join("")
    : `<p class="muted small">אין אתרים שנפתחים לפי משתמש</p>`}</fieldset>`;
  dialog(`קבוצה — ${g.Name}`, [{ name: "name", label: "שם", value: g.Name, required: true }, ...limitFields(g, "כמו ברירת המחדל לכולם"),
    { html: hoursHtml("gh", g.hours_json, "כמו השעות הכלליות") }, { html: pick }], async v => {
    await api("PUT", `groups/${g.ID}`, { name: v.name, ...limitBody(v), hours_json: hoursRead("gh", v) });
    const appIDs = ownApps.filter(a => v["gapp_" + a.name]).map(a => a.id);
    await api("PUT", `groups/${g.ID}/apps`, { app_ids: appIDs });
    await api("PUT", `groups/${g.ID}/sites`, { site_ids: ownSites.filter(s => v["gsite_" + s.id]).map(s => s.id) });
    toast("נשמר ונשלח לעמדות"); loaders.users();
  });
}

// ---------- user: extra fields + temporary programs ----------
function userExtraFields(u = {}) {
  return [{ html: hoursHtml("uh", u.hours_json, "כמו הקבוצה / השעות הכלליות") }];
}
async function tempAppsHtml(userId) {
  if (!userId) return "";
  const t = await api("GET", `users/${userId}/temp-apps`);
  if (!t.length) return "";
  return `<fieldset class="apps-pick"><legend>תוכנות לזמן מוגבל</legend>${t.map(g => `<div>${esc(g.name)} — עד ${fmtTime(g.expires_at)}
    <button type="button" class="link danger" data-revoke="${g.app_id}">הסרה</button></div>`).join("")}</fieldset>`;
}
function bindRevoke(userId) {
  $$("[data-revoke]").forEach(b => b.onclick = () => run(() => api("DELETE", `users/${userId}/apps/${b.dataset.revoke}`), "הוסרה").then(() => b.parentElement.remove()));
}

// ---------- programs for many users at once ----------
state.userSel = new Set();
function bindUserSelection() {
  $$("[data-usel]").forEach(c => c.onclick = e => { e.stopPropagation(); c.checked ? state.userSel.add(+c.dataset.usel) : state.userSel.delete(+c.dataset.usel); updateGrantBtn(); });
  const all = $("#usel-all");
  if (all) all.onchange = () => { $$("[data-usel]").forEach(c => { c.checked = all.checked; all.checked ? state.userSel.add(+c.dataset.usel) : state.userSel.delete(+c.dataset.usel); }); updateGrantBtn(); };
  updateGrantBtn();
}
function updateGrantBtn() {
  const b = $("#btn-grant");
  if (!b) return;
  b.disabled = !state.userSel.size;
  b.textContent = state.userSel.size ? `הוספת תוכנות ל-${state.userSel.size} נבחרים` : "הוספת תוכנות לנבחרים";
}
async function grantDialog() {
  const ids = [...state.userSel];
  if (!ids.length) return;
  const apps = (await api("GET", "apps")).filter(a => !a.for_all && a.kind !== "system");
  const uniq = [];
  for (const a of apps) if (!uniq.find(x => x.name === a.name)) uniq.push(a);
  if (!uniq.length) return toast("אין בקטלוג תוכנות שנפתחות לפי משתמש. מוסיפים בהגדרות ← קטלוג תוכנות (\"רק לקטלוג\")", true);
  dialog(`הוספת תוכנות ל-${ids.length} משתמשים`, [
    { html: `<fieldset class="apps-pick"><legend>תוכנות</legend>${uniq.map(a => `<label class="check"><input type="checkbox" name="g_${esc(a.name)}"> ${esc(a.name)}</label>`).join("")}</fieldset>` },
    { name: "dur", label: "לכמה זמן", type: "select", value: "0", options: [["0", "קבוע"], ["1", "שעה"], ["2", "שעתיים"], ["3", "3 שעות"], ["24", "יום"], ["168", "שבוע"], ["720", "30 יום"], ["x", "מספר שעות אחר…"]] },
    { name: "hrs", label: "מספר שעות (אם בחרתם \"אחר\")", type: "number", min: 0.25, step: "0.25", value: "" },
  ], async v => {
    const appIDs = apps.filter(a => v["g_" + a.name]).map(a => a.id);
    if (!appIDs.length) throw new Error("לא נבחרה תוכנה");
    const hours = v.dur === "x" ? +v.hrs : +v.dur;
    if (v.dur === "x" && !(hours > 0)) throw new Error("הזינו מספר שעות");
    await api("POST", "users/grant-apps", { user_ids: ids, app_ids: appIDs, hours });
    toast(hours ? `נפתח ל-${ids.length} משתמשים ל-${hours} שעות` : `נפתח ל-${ids.length} משתמשים`);
    state.userSel.clear(); loaders.users();
  }, "הוספה");
}

// ---------- defaults for everyone + general opening hours (settings tab) ----------
function renderDefaults(s) {
  const el = $("#defaults-form");
  if (!el) return;
  const v = k => s.settings[k];
  const editable = can("settings");
  el.innerHTML = `<div class="row2">
    <label>מכסה יומית (דקות)<input data-def="default_quota_daily_sec" data-unit="min" type="number" min="0" value="${minIn(+v("default_quota_daily_sec") || null)}" placeholder="ללא"></label>
    <label>מכסה שבועית (דקות)<input data-def="default_quota_weekly_sec" data-unit="min" type="number" min="0" value="${minIn(+v("default_quota_weekly_sec") || null)}" placeholder="ללא"></label>
    <label>מכסה חודשית (דקות)<input data-def="default_quota_monthly_sec" data-unit="min" type="number" min="0" value="${minIn(+v("default_quota_monthly_sec") || null)}" placeholder="ללא"></label>
    <label>מכסה כוללת (דקות)<input data-def="default_quota_total_sec" data-unit="min" type="number" min="0" value="${minIn(+v("default_quota_total_sec") || null)}" placeholder="ללא"></label>
    <label>מינוס מרבי (₪)<input data-def="max_debt_agorot" data-unit="ag" type="number" min="0" step="0.01" value="${agIn(+v("max_debt_agorot") || null)}" placeholder="0 — אין מינוס"></label>
    <label>מחיר דף מודפס (₪)<input data-def="print_page_agorot" data-unit="ag" type="number" min="0" step="0.01" value="${agIn(+v("print_page_agorot") || null)}" placeholder="0 — חינם"></label>
    <label>מחיר דף צבעוני (₪)<input data-def="print_color_page_agorot" data-unit="ag" type="number" min="0" step="0.01" value="${agIn(+v("print_color_page_agorot") || null)}" placeholder="כמו שחור-לבן"></label>
  </div><p class="muted small">ריק או 0 = ללא. קבוצה ומשתמש יכולים לדרוס כל אחד מאלה (עריכת קבוצה / עריכת משתמש).</p>`;
  $$("[data-def]", el).forEach(i => i.disabled = !editable);
  $("#hours-form").innerHTML = hoursHtml("sh", v("open_hours") || "always", "");
  $$("#hours-form input, #hours-form select").forEach(i => i.disabled = !editable);
}
function saveDefaults() {
  const settings = {};
  $$("[data-def]").forEach(i => {
    const x = i.value.trim() === "" ? 0 : +i.value;
    settings[i.dataset.def] = String(i.dataset.unit === "min" ? Math.round(x * 60) : Math.round(x * 100));
  });
  const v = {};
  $$("#hours-form input, #hours-form select").forEach(i => v[i.name] = i.type === "checkbox" ? i.checked : i.value);
  const h = hoursRead("sh", v);
  settings.open_hours = h === "always" ? "" : h;
  return run(() => api("PUT", "settings", { settings }), "נשמר ונשלח");
}
document.addEventListener("click", e => {
  if (e.target.id === "btn-grant") grantDialog();
  if (e.target.id === "btn-save-defaults") saveDefaults().catch(() => { });
});


// ---------- the kiosk file browser (settings card) ----------
function explorerParse(raw) {
  try { const o = JSON.parse(raw || "{}"); return o && typeof o === "object" ? o : {}; } catch { return {}; }
}
// the browser keeps types with a leading dot (".docx")
const extList = t => [...new Set(t.split(/[,;|\s]+/).map(x => x.trim().replace(/^\*/, "").replace(/^\./, "").toLowerCase()).filter(Boolean).map(x => "." + x))];
const EX_VIEWS = [["Details", "פרטים"], ["List", "רשימה"], ["S", "סמלים קטנים"], ["M", "סמלים בינוניים"], ["L", "סמלים גדולים"], ["XL", "סמלים גדולים מאוד"], ["Tiles", "אריחים"]];
const EX_PANES = [["Preview", "תצוגה מקדימה"], ["Details", "פרטי הקובץ"], ["None", "בלי חלונית"]];
const validPath = p => /^[a-zA-Z]:\\|^\\\\/.test(p);
const lastName = p => p.split("\\").filter(Boolean).pop() || p;

// The folders of the browser: each one is "view and copy only" or "read and
// write", with a name and what is hidden inside it (picked from a station).
function exFolderRows() {
  const rows = state.exFolders || [];
  if (!rows.length) return `<p class="muted small">אין תיקיות נוספות — רק "המסמכים שלי" והתקנים.</p>`;
  return rows.map((f, i) => `<div class="exrow" data-exi="${i}">
      <select data-exk="work"><option value="0" ${f.work ? "" : "selected"}>צפייה והעתקה בלבד</option><option value="1" ${f.work ? "selected" : ""}>קריאה וכתיבה</option></select>
      <input data-exk="Title" value="${esc(f.Title || "")}" placeholder="שם בסייר">
      <input data-exk="Path" dir="ltr" value="${esc(f.Path || "")}" placeholder="D:\\חומרי לימוד">
      <button type="button" class="link" data-expick="${i}">בחירה מעמדה…</button>
      <button type="button" class="link" data-exhide="${i}">מה להסתיר בתוכה${f.Exclusions && f.Exclusions.length ? ` (${f.Exclusions.length})` : ""}…</button>
      <button type="button" class="link danger" data-exdel="${i}" title="הסרה">✕</button>
    </div>`).join("");
}
function exReadRows() { // the inputs back into state.exFolders
  $$("#ex-folders .exrow").forEach(row => {
    const f = state.exFolders[+row.dataset.exi];
    if (!f) return;
    f.work = $("[data-exk=work]", row).value === "1";
    f.Title = $("[data-exk=Title]", row).value.trim();
    f.Path = $("[data-exk=Path]", row).value.trim();
  });
}
function exRedraw() { exReadRows(); $("#ex-folders").innerHTML = exFolderRows(); exBindRows(); }
function exBindRows() {
  const off = !can("settings");
  $$("#ex-folders input, #ex-folders select, #ex-folders button").forEach(x => x.disabled = off);
  $$("[data-exdel]").forEach(b => b.onclick = () => { exReadRows(); state.exFolders.splice(+b.dataset.exdel, 1); $("#ex-folders").innerHTML = exFolderRows(); exBindRows(); });
  $$("[data-expick]").forEach(b => b.onclick = () => {
    exReadRows();
    const f = state.exFolders[+b.dataset.expick];
    folderPicker({ mode: "pick", start: f.Path ? f.Path.replace(/\\[^\\]*\\?$/, "") : "" }, p => {
      f.Path = p; if (!f.Title) f.Title = lastName(p);
      $("#ex-folders").innerHTML = exFolderRows(); exBindRows();
    });
  });
  $$("[data-exhide]").forEach(b => b.onclick = () => {
    exReadRows();
    const f = state.exFolders[+b.dataset.exhide];
    if (!validPath(f.Path)) { toast("קודם בוחרים את התיקייה (נתיב מלא)", true); return; }
    folderPicker({ mode: "hide", start: f.Path, root: f.Path, selected: f.Exclusions || [] }, list => {
      f.Exclusions = list; $("#ex-folders").innerHTML = exFolderRows(); exBindRows();
    });
  });
}

// Folder picker: browses one online station (names only, through a signed
// command). mode "pick" returns a folder; mode "hide" returns the ticked
// files/folders inside root (hidden in the browser).
async function folderPicker(o, done) {
  let sts;
  try { sts = (await api("GET", "stations")).filter(x => x.Status === "Online" || x.Status === "Maintenance"); } catch { sts = []; }
  if (!sts.length) { toast("אין עמדה מחוברת לעיון בתיקיות. אפשר לכתוב את הנתיב ידנית.", true); return; }
  const sel = new Set((o.selected || []).map(x => x.toLowerCase()));
  const orig = new Map((o.selected || []).map(x => [x.toLowerCase(), x]));
  const dlg = h(`<dialog class="picker"><div class="toolbar"><b>${o.mode === "hide" ? "מה להסתיר בתיקייה" : "בחירת תיקייה"}</b><span class="spacer"></span>
      <label class="small">עמדה <select data-st>${sts.map(x => `<option>${esc(x.StationID)}</option>`).join("")}</select></label></div>
    <div class="pathbar"><button type="button" class="link" data-up>⬆ למעלה</button> <span class="ltr" data-path></span></div>
    <div class="pickerlist" data-list><p class="muted">טוען…</p></div>
    ${o.mode === "hide" ? `<p class="muted small">מה שמסומן לא יופיע בסייר (גם מה שבתוכו). אפשר להיכנס לתיקיות ולסמן גם בתוכן.</p>
      <label class="small">או נתיב ידני להסתרה <input data-manual dir="ltr" placeholder="${esc(o.root)}\\..."></label>` : ""}
    <div class="toolbar"><span class="muted small" data-count></span><span class="spacer"></span>
      <button type="button" data-cancel>ביטול</button><button type="button" class="primary" data-ok>${o.mode === "hide" ? "שמירה" : "בחירת התיקייה הזאת"}</button></div></dialog>`);
  document.body.append(dlg);
  let cur = o.start || "";
  const join = (a, b) => a.endsWith("\\") ? a + b : a + "\\" + b;
  const inRoot = p => !o.root || p.toLowerCase() === o.root.toLowerCase() || p.toLowerCase().startsWith(o.root.toLowerCase().replace(/\\$/, "") + "\\");
  const count = () => { $("[data-count]", dlg).textContent = o.mode === "hide" ? `${sel.size} מוסתרים` : ""; };
  async function load(p) {
    $("[data-list]", dlg).innerHTML = `<p class="muted">טוען…</p>`;
    $("[data-path]", dlg).textContent = p || "כוננים";
    $("[data-up]", dlg).disabled = !p || (o.root && p.toLowerCase() === o.root.toLowerCase());
    $("[data-ok]", dlg).disabled = o.mode === "pick" && !p;
    let l;
    try { l = await api("POST", "browse", { station_id: $("[data-st]", dlg).value, path: p }); }
    catch (e) {
      const m = { station_offline: "העמדה לא מחוברת", station_timeout: "העמדה לא ענתה", station_failed: "העמדה לא יודעת להציג תיקיות (צריך לעדכן אותה)" };
      $("[data-list]", dlg).innerHTML = `<p class="error">${esc(m[e.code] || e.message)}</p>`; return;
    }
    cur = l.path || "";
    $("[data-path]", dlg).textContent = cur || "כוננים";
    if (l.error) { $("[data-list]", dlg).innerHTML = `<p class="error ltr">${esc(l.error)}</p>`; return; }
    const item = (name, dir) => {
      const full = cur ? join(cur, name) : name;
      const box = o.mode === "hide" && cur ? `<input type="checkbox" data-full="${esc(full)}" ${sel.has(full.toLowerCase()) ? "checked" : ""}>` : "";
      return `<div class="pickitem">${box}${dir ? `<button type="button" class="link" data-into="${esc(full)}">📁 ${esc(name)}</button>` : `<span>📄 ${esc(name)}</span>`}</div>`;
    };
    $("[data-list]", dlg).innerHTML = (l.dirs || []).map(d => item(d, true)).join("") + (o.mode === "hide" ? (l.files || []).map(f => item(f, false)).join("") : "") +
      (!(l.dirs || []).length && !(o.mode === "hide" && (l.files || []).length) ? `<p class="muted">ריק</p>` : "") +
      (l.more ? `<p class="muted small">יש עוד פריטים שלא מוצגים</p>` : "");
    $$("[data-into]", dlg).forEach(b => b.onclick = () => load(b.dataset.into));
    $$("[data-full]", dlg).forEach(c => c.onchange = () => {
      const k = c.dataset.full.toLowerCase();
      if (c.checked) { sel.add(k); orig.set(k, c.dataset.full); } else sel.delete(k);
      count();
    });
    count();
  }
  $("[data-up]", dlg).onclick = () => {
    const up = /^[a-zA-Z]:\\?$/.test(cur) ? "" : cur.replace(/\\[^\\]*\\?$/, "").replace(/^([a-zA-Z]:)$/, "$1\\");
    if (o.root && !inRoot(up)) return;
    load(up);
  };
  $("[data-st]", dlg).onchange = () => load(cur);
  const close = () => dlg.remove();
  $("[data-cancel]", dlg).onclick = close;
  dlg.addEventListener("cancel", e => { e.preventDefault(); close(); });
  $("[data-ok]", dlg).onclick = () => {
    if (o.mode === "pick") { done(cur); close(); return; }
    const m = $("[data-manual]", dlg).value.trim();
    if (m) {
      if (!validPath(m) || !inRoot(m)) { toast("הנתיב צריך להיות בתוך התיקייה", true); return; }
      sel.add(m.toLowerCase()); orig.set(m.toLowerCase(), m);
    }
    done([...sel].map(k => orig.get(k) || k)); close();
  };
  dlg.showModal();
  load(cur);
}

function renderExplorer(s) {
  const el = $("#explorer-form");
  if (!el) return;
  const c = explorerParse(s.settings.explorer_config);
  state.exFolders = [...(c.Roots || []).map(r => ({ ...r, work: false })), ...(c.WorkRoots || []).map(r => ({ ...r, work: true }))]
    .map(r => ({ Path: r.Path || "", Title: r.Title || "", Exclusions: r.Exclusions || [], work: r.work }));
  const chk = (id, label, on) => `<label class="check"><input type="checkbox" id="${id}" ${on ? "checked" : ""}> ${label}</label>`;
  const opts = (list, v) => list.map(([k, t]) => `<option value="${k}" ${k === v ? "selected" : ""}>${t}</option>`).join("");
  el.innerHTML = `
    <label>כותרת החלון<input id="ex-title" value="${esc(c.WindowTitle || "סייר הקבצים")}"></label>
    <h4>תיקיות בסייר (בנוסף ל"המסמכים שלי")</h4>
    <div id="ex-folders"></div>
    <button type="button" class="link" id="btn-ex-add" data-perm="settings">+ הוספת תיקייה</button>
    <h4>קבצים</h4>
    <label>להציג רק את סוגי הקבצים האלה (ריק = הכל)<input id="ex-show" dir="ltr" value="${esc((c.ShowExt || []).map(x => x.replace(/^\./, "")).join(", "))}" placeholder="docx, pdf, jpg"></label>
    ${chk("ex-extdev", "הסינון לפי סוג חל גם על התקנים", c.ExtOnDevices !== false)}
    ${chk("ex-open", "פתיחת קבצים בלחיצה כפולה (בתוכנה המשויכת, אם היא מותרת)", c.OpenFiles)}
    <label>סוגים שמותר לפתוח (ריק = כל מה שמוצג)<input id="ex-openext" dir="ltr" value="${esc((c.OpenExt || []).map(x => x.replace(/^\./, "")).join(", "))}" placeholder="docx, pdf"></label>
    <h4>דיסק-און-קי והתקנים</h4>
    ${chk("ex-hidedev", "בלי התקנים חיצוניים בכלל", c.HideDevices)}
    ${chk("ex-single", "רק התקן אחד בכל פעם (שלא יעבירו קבצים בין שני התקנים)", c.SingleDevice)}
    ${chk("ex-alldrives", "להציג גם כוננים פנימיים נוספים כהתקן", c.AllDriveTypes)}
    ${chk("ex-del", "מותר למחוק קבצים בהתקן", c.AllowDeviceDelete !== false)}
    <h4>תצוגה (למי שעוד לא שינה לעצמו)</h4>
    <div class="cols2">
      <label>תצוגת הקבצים<select id="ex-view">${opts(EX_VIEWS, c.ViewMode || "Details")}</select></label>
      <label>חלונית בצד<select id="ex-pane">${opts(EX_PANES, c.Pane || "Preview")}</select></label>
    </div>
    ${chk("ex-checks", "תיבות סימון ליד הקבצים", c.CheckBoxes !== false)}`;
  $("#ex-folders").innerHTML = exFolderRows();
  exBindRows();
  $("#btn-ex-add").onclick = () => { exReadRows(); state.exFolders.push({ Path: "", Title: "", Exclusions: [], work: false }); $("#ex-folders").innerHTML = exFolderRows(); exBindRows(); };
  $$("#explorer-form > label input, #explorer-form > label select, #explorer-form .check input, #explorer-form .cols2 select, #btn-ex-add").forEach(i => i.disabled = !can("settings"));
  state.explorerBase = c;
}
function saveExplorer() {
  return run(async () => {
    exReadRows();
    const fs = state.exFolders.filter(f => f.Path);
    for (const f of fs) if (!validPath(f.Path)) throw new Error(`נתיב לא תקין: ${f.Path} (צריך נתיב מלא, למשל D:\\חומרים)`);
    const def = f => ({ Path: f.Path, Title: f.Title || lastName(f.Path), Exclusions: f.Exclusions || [] });
    const c = Object.assign({}, state.explorerBase || {}, {
      WindowTitle: $("#ex-title").value.trim() || "סייר הקבצים",
      Roots: fs.filter(f => !f.work).map(def), WorkRoots: fs.filter(f => f.work).map(def),
      ShowExt: extList($("#ex-show").value), ExtOnDevices: $("#ex-extdev").checked,
      OpenFiles: $("#ex-open").checked, OpenExt: extList($("#ex-openext").value),
      HideDevices: $("#ex-hidedev").checked, SingleDevice: $("#ex-single").checked, AllDriveTypes: $("#ex-alldrives").checked,
      AllowDeviceDelete: $("#ex-del").checked,
      ViewMode: $("#ex-view").value, Pane: $("#ex-pane").value, CheckBoxes: $("#ex-checks").checked,
    });
    await api("PUT", "settings", { settings: { explorer_config: JSON.stringify(c) } });
    state.explorerBase = c;
  }, "נשמר — הסייר בעמדות יתעדכן תוך שניות");
}
document.addEventListener("click", e => { if (e.target.id === "btn-save-explorer") saveExplorer().catch(() => { }); });
