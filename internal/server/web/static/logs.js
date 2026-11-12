// Logs: the server's, and from each connected station its service and kiosk
// screen (fetched on demand with a signed command). Search, errors only,
// newest first, download. Loaded after app.js.
"use strict";

let logText = "", logName = "";

loaders.logs = async () => {
  const sts = await api("GET", "stations").catch(() => []);
  const sel = $("#log-src"), cur = sel.value;
  sel.innerHTML = `<option value="server">🖧 השרת (תוכנת הניהול)</option>` + (sts || []).map(s =>
    `<optgroup label="${esc(s.StationID)}${s.Status === "Online" ? "" : " (לא מחוברת)"}">
      <option value="st:${esc(s.StationID)}:service">🖥️ ${esc(s.StationID)} — שירות העמדה</option>
      <option value="st:${esc(s.StationID)}:shell">🖥️ ${esc(s.StationID)} — מסך הקיוסק</option></optgroup>`).join("");
  if (cur && [...sel.options].some(o => o.value === cur)) sel.value = cur;
  if (!logText) logLoad();
};

async function logLoad() {
  const v = $("#log-src").value || "server";
  $("#log-state").textContent = v === "server" ? "טוען…" : "מבקש מהעמדה… (עד 15 שניות)";
  try {
    let r;
    if (v === "server") r = await api("GET", "logs/server");
    else { const [, id, name] = v.split(":"); r = await api("POST", `stations/${encodeURIComponent(id)}/logs/${name}`); }
    logText = r.text || ""; logName = v.replace(/:/g, "-");
    $("#log-state").textContent = `נטען ${fmtTime(r.at || Date.now() / 1000)} · ${logText.split("\n").length} שורות`;
  } catch (e) {
    const m = { station_offline: "העמדה לא מחוברת", station_timeout: "העמדה לא שלחה את הלוג (אולי היא בגרסה ישנה — צריך לעדכן אותה)", not_found: "אין עדיין לוג" };
    $("#log-state").textContent = m[e.code] || e.message;
    logText = "";
  }
  logRender();
}

function logRender() {
  const q = $("#log-q").value.trim().toLowerCase();
  const errs = $("#log-errors").checked;
  const bad = /error|fail|panic|exception|traceback|warning|denied|refused|שגיאה|נכשל/i;
  let lines = logText.split("\n").filter(l => l.trim());
  if (errs) lines = lines.filter(l => bad.test(l));
  if (q) lines = lines.filter(l => l.toLowerCase().includes(q));
  if ($("#log-newest").checked) lines.reverse();
  const shown = lines.slice(0, 5000);
  $("#log-out").innerHTML = shown.length ? shown.map(l => `<div class="${bad.test(l) ? "logbad" : ""}">${esc(l)}</div>`).join("")
    : `<p class="muted">${logText ? "אין שורות שמתאימות לסינון" : "אין תוכן"}</p>`;
  $("#log-count").textContent = logText ? `${shown.length} שורות מוצגות` + (lines.length > shown.length ? ` (מתוך ${lines.length})` : "") : "";
}

$("#log-src").onchange = () => logLoad();
$("#log-reload").onclick = () => logLoad();
$("#log-q").oninput = () => logRender();
$("#log-errors").onchange = () => logRender();
$("#log-newest").onchange = () => logRender();
$("#log-download").onclick = () => {
  if (!logText) return;
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([logText], { type: "text/plain;charset=utf-8" }));
  a.download = `${logName || "log"}-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-")}.txt`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
};
