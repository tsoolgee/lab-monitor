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
  return [{ html: `<div class="row2">` },
    { name: "debt", label: "מינוס מרבי (₪)", type: "number", min: 0, step: "0.01", value: agIn(u.max_debt_agorot), placeholder: "כמו הקבוצה / כולם", hint: "ריק = כמו הקבוצה או ברירת המחדל" },
    { html: `</div>` }, { html: hoursHtml("uh", u.hours_json, "כמו הקבוצה / השעות הכלליות") }];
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
const rootsToText = rs => (rs || []).map(r => r.Title && r.Title !== r.Path ? `${r.Path} | ${r.Title}` : r.Path).join("\n");
function textToRoots(t) {
  return t.split("\n").map(l => l.trim()).filter(Boolean).map(l => {
    const [p, title] = l.split("|").map(x => x.trim());
    if (!/^[a-zA-Z]:\\|^\\\\/.test(p)) throw new Error(`נתיב לא תקין: ${p} (צריך נתיב מלא, למשל D:\\חומרים)`);
    return { Path: p, Title: title || p.split("\\").filter(Boolean).pop() || p, Exclusions: [] };
  });
}
// the browser keeps types with a leading dot (".docx")
const extList = t => [...new Set(t.split(/[,;|\s]+/).map(x => x.trim().replace(/^\*/, "").replace(/^\./, "").toLowerCase()).filter(Boolean).map(x => "." + x))];
function renderExplorer(s) {
  const el = $("#explorer-form");
  if (!el) return;
  const c = explorerParse(s.settings.explorer_config);
  const chk = (id, label, on) => `<label class="check"><input type="checkbox" id="${id}" ${on ? "checked" : ""}> ${label}</label>`;
  el.innerHTML = `
    <label>כותרת החלון<input id="ex-title" value="${esc(c.WindowTitle || "סייר הקבצים")}"></label>
    <label>תיקיות לצפייה והעתקה בלבד (שורה לכל תיקייה: נתיב | שם)<textarea id="ex-roots" dir="ltr" rows="3" placeholder="D:\\חומרי לימוד | חומרי לימוד">${esc(rootsToText(c.Roots))}</textarea></label>
    <label>תיקיות עבודה — קריאה וכתיבה (בנוסף ל"המסמכים שלי")<textarea id="ex-work" dir="ltr" rows="2" placeholder="D:\\עבודות | עבודות">${esc(rootsToText(c.WorkRoots))}</textarea></label>
    <label>להציג רק את סוגי הקבצים האלה (ריק = הכל)<input id="ex-show" dir="ltr" value="${esc((c.ShowExt || []).map(x => x.replace(/^\./, "")).join(", "))}" placeholder="docx, pdf, jpg"></label>
    ${chk("ex-open", "פתיחת קבצים בלחיצה כפולה (בתוכנה המשויכת, אם היא מותרת)", c.OpenFiles)}
    <label>סוגים שמותר לפתוח (ריק = כל מה שמוצג)<input id="ex-openext" dir="ltr" value="${esc((c.OpenExt || []).map(x => x.replace(/^\./, "")).join(", "))}" placeholder="docx, pdf"></label>
    <h4>דיסק-און-קי והתקנים</h4>
    ${chk("ex-hidedev", "בלי התקנים חיצוניים בכלל", c.HideDevices)}
    ${chk("ex-single", "רק התקן אחד בכל פעם (שלא יעבירו קבצים בין שני התקנים)", c.SingleDevice)}
    ${chk("ex-alldrives", "להציג גם כוננים פנימיים נוספים כהתקן", c.AllDriveTypes)}
    ${chk("ex-del", "מותר למחוק קבצים בהתקן", c.AllowDeviceDelete !== false)}`;
  $$("#explorer-form input, #explorer-form textarea").forEach(i => i.disabled = !can("settings"));
  state.explorerBase = c;
}
function saveExplorer() {
  return run(async () => {
    const c = Object.assign({}, state.explorerBase || {}, {
      WindowTitle: $("#ex-title").value.trim() || "סייר הקבצים",
      Roots: textToRoots($("#ex-roots").value), WorkRoots: textToRoots($("#ex-work").value),
      ShowExt: extList($("#ex-show").value), OpenFiles: $("#ex-open").checked, OpenExt: extList($("#ex-openext").value),
      HideDevices: $("#ex-hidedev").checked, SingleDevice: $("#ex-single").checked, AllDriveTypes: $("#ex-alldrives").checked,
      AllowDeviceDelete: $("#ex-del").checked, ExtOnDevices: true,
    });
    await api("PUT", "settings", { settings: { explorer_config: JSON.stringify(c) } });
    state.explorerBase = c;
  }, "נשמר — הסייר בעמדות יתעדכן תוך שניות");
}
document.addEventListener("click", e => { if (e.target.id === "btn-save-explorer") saveExplorer().catch(() => { }); });
