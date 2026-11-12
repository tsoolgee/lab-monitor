// Alerts: filter (status, severity, station, type, period, text), sort, and
// smart grouping of repeating alerts. Loaded after app.js (replaces loaders.alerts).
"use strict";

const AL_SEV = { critical: ["חמור", 3], warning: ["אזהרה", 2], info: ["מידע", 1] };
let alData = [];

function alKindName(k) { return (typeof ALERT !== "undefined" && ALERT[k]) || k; }

function alFilters() {
  return {
    state: $("#al-state").value, sev: $("#al-sev").value, station: $("#al-station").value, kind: $("#al-kind").value,
    period: +$("#al-period").value, from: alTime("#al-from"), to: alTime("#al-to"), q: $("#al-q").value.trim().toLowerCase(), sort: $("#al-sort").value, group: $("#al-group").checked,
  };
}

// a datetime-local field as unix seconds (0 = empty)
function alTime(sel) { const v = $(sel).value; const t = v ? new Date(v).getTime() : NaN; return isNaN(t) ? 0 : Math.floor(t / 1000); }
function alLocal(d) { const p = n => String(n).padStart(2, "0"); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`; }

function alMatch(a, f, now) {
  return (f.state === "all" || !a.Acked) &&
    (!f.sev || a.Severity === f.sev) &&
    (!f.station || a.StationID === f.station) &&
    (!f.kind || a.Kind === f.kind) &&
    (f.period <= 0 || a.TS >= now - f.period * 86400) &&
    (f.period !== -1 || ((!f.from || a.TS >= f.from) && (!f.to || a.TS <= f.to))) &&
    (!f.q || `${a.StationID} ${alKindName(a.Kind)} ${a.Kind} ${a.Details}`.toLowerCase().includes(f.q));
}

function alFillSelect(sel, values, label, all) {
  const cur = sel.value;
  sel.innerHTML = `<option value="">${all}</option>` + values.map(v => `<option value="${esc(v)}">${esc(label(v))}</option>`).join("");
  if (values.includes(cur)) sel.value = cur;
}

function alRender() {
  const f = alFilters();
  const now = Date.now() / 1000;
  let rows = alData.filter(a => alMatch(a, f, now));
  // smart grouping: the same station + type is one row with a count and the latest time
  if (f.group) {
    const g = new Map();
    for (const a of rows) {
      const k = a.StationID + "\u0000" + a.Kind;
      const x = g.get(k);
      if (!x) { g.set(k, { ...a, count: 1, first: a.TS, ids: [a.ID], open: a.Acked ? 0 : 1 }); continue; }
      x.count++; x.ids.push(a.ID); x.open += a.Acked ? 0 : 1;
      if (a.TS > x.TS) Object.assign(x, { TS: a.TS, Details: a.Details, Severity: a.Severity });
      x.first = Math.min(x.first, a.TS);
      x.Acked = x.open === 0;
    }
    rows = [...g.values()];
  }
  const sevRank = a => (AL_SEV[a.Severity] || ["", 0])[1];
  const by = {
    new: (a, b) => b.TS - a.TS,
    old: (a, b) => a.TS - b.TS,
    sev: (a, b) => sevRank(b) - sevRank(a) || b.TS - a.TS,
    station: (a, b) => a.StationID.localeCompare(b.StationID, "he", { numeric: true }) || b.TS - a.TS,
    kind: (a, b) => alKindName(a.Kind).localeCompare(alKindName(b.Kind), "he") || b.TS - a.TS,
    count: (a, b) => (b.count || 1) - (a.count || 1) || b.TS - a.TS,
  }[f.sort] || ((a, b) => b.TS - a.TS);
  rows.sort(by);
  $("#alert-table").innerHTML = table([
    ["זמן", a => fmtTime(a.TS) + (a.count > 1 ? `<div class="muted small">מ-${fmtTime(a.first)}</div>` : "")],
    ["עמדה", a => stationTag(a.StationID)],
    ["חומרה", a => `<span class="pill ${esc(a.Severity)}">${(AL_SEV[a.Severity] || [esc(a.Severity)])[0]}</span>`],
    ["מה קרה", a => esc(alKindName(a.Kind)) + (a.count > 1 ? ` <span class="pill">×${a.count}</span>` : "")],
    ["פרטים", a => `<span class="ltr small">${esc(a.Details)}</span>`],
    ["", a => a.Acked ? '<span class="muted">טופל</span>' : (can("commands") ? `<button class="link" data-alack="${(a.ids || [a.ID]).join(",")}">טופל</button>` : "")],
  ], rows, f.state === "all" ? "אין התראות" : "אין התראות פתוחות 🎉");
  const openN = rows.reduce((n, a) => n + (a.Acked ? 0 : (a.open || 1)), 0);
  $("#al-count").textContent = `${rows.length} ${f.group ? "קבוצות" : "התראות"} מוצגות` + (openN ? ` · ${openN} פתוחות` : "");
  $("#al-ackall").disabled = !openN || !can("commands");
  $$("[data-alack]").forEach(b => b.onclick = () => alAck(b.dataset.alack.split(",").map(Number)));
}

async function alAck(ids) {
  await run(async () => { for (const id of ids) await api("POST", `alerts/${id}/ack`); }, ids.length > 1 ? `${ids.length} התראות סומנו כטופלו` : "סומן כטופל");
  for (const a of alData) if (ids.includes(a.ID)) a.Acked = true;
  alRender();
  refreshAlertCount();
}

loaders.alerts = async () => {
  const all = $("#al-state").value === "all";
  const f = alFilters();
  $("#al-range").classList.toggle("hidden", f.period !== -1);
  // a range is asked from the server: older alerts too, not only the latest 1000
  const qs = new URLSearchParams();
  if (all) qs.set("all", "1");
  if (f.period === -1) { if (f.from) qs.set("from", f.from); if (f.to) qs.set("to", f.to); }
  alData = await api("GET", "alerts" + (qs.toString() ? "?" + qs : "")) || [];
  alFillSelect($("#al-station"), [...new Set(alData.map(a => a.StationID))].sort((a, b) => a.localeCompare(b, "he", { numeric: true })), v => v, "כל העמדות");
  alFillSelect($("#al-kind"), [...new Set(alData.map(a => a.Kind))].sort((a, b) => alKindName(a).localeCompare(alKindName(b), "he")), alKindName, "כל הסוגים");
  alRender();
  refreshAlertCount(alData.filter(a => !a.Acked));
};

$("#al-state").onchange = () => loaders.alerts();
for (const k of ["sev", "station", "kind", "period", "sort", "group"]) {
  const el = $("#al-" + k);
  el.onchange = () => {
    if (["sort", "group", "period"].includes(k)) {
      try { localStorage.setItem("al-" + k, el.type === "checkbox" ? (el.checked ? "1" : "0") : el.value); } catch { }
    }
    if (k === "period") {
      if (el.value === "-1" && !$("#al-from").value) { // a start: today from midnight until now
        const d = new Date(); $("#al-to").value = alLocal(d); d.setHours(0, 0, 0, 0); $("#al-from").value = alLocal(d);
      }
      loaders.alerts(); return;
    }
    alRender();
  };
}
$("#al-q").oninput = () => alRender();
for (const id of ["#al-from", "#al-to"]) $(id).onchange = () => loaders.alerts();
$("#al-ackall").onclick = () => {
  const f = alFilters(), now = Date.now() / 1000;
  const ids = alData.filter(a => !a.Acked && alMatch(a, f, now)).map(a => a.ID);
  if (!ids.length) return;
  dialog("סימון כטופלו", [{ html: `<p>לסמן ${ids.length} התראות פתוחות שמוצגות עכשיו כטופלו?</p>` }], () => alAck(ids), "סימון");
};
try { // remembered choices
  for (const k of ["sort", "group", "period"]) {
    const v = localStorage.getItem("al-" + k);
    if (v == null) continue;
    const el = $("#al-" + k);
    if (el.type === "checkbox") el.checked = v === "1"; else el.value = v;
  }
} catch { }
