// Simple mode (the default): a home page with the daily actions as big
// buttons, a short menu in plain words; everything technical is behind
// "advanced options" at the bottom of the menu. Loaded after app.js.
"use strict";

// ---------- simple / advanced ----------
function setAdvanced(on) {
  document.body.classList.toggle("simple", !on);
  const t = $("#adv-toggle"); if (t) t.checked = on;
  try { localStorage.setItem("advanced", on ? "1" : "0"); } catch { }
}
{
  let on = false;
  try { on = localStorage.getItem("advanced") === "1"; } catch { }
  setAdvanced(on);
  $("#adv-toggle").onchange = e => setAdvanced(e.target.checked);
}

// ---------- home ----------
const onlineIds = () => (state.stations || []).filter(s => s.connected).map(s => s.StationID);

function sendAll(type, params, doneText) {
  const ids = onlineIds();
  if (!ids.length) { toast("אין עמדות מחוברות", true); return Promise.resolve(); }
  return api("POST", "commands", { station_ids: ids, type, params }).then(res => {
    const bad = (res || []).filter(r => r.error);
    toast(bad.length ? `נשלח, ${bad.length} עמדות לא קיבלו` : doneText.replace("{n}", ids.length), bad.length > 0);
  });
}

loaders.home = async () => {
  const [o, users, alerts] = await Promise.all([api("GET", "overview"), api("GET", "users").catch(() => []), api("GET", "alerts").catch(() => [])]);
  state.stations = o.stations || []; state.sessions = o.sessions || []; state.users = users || [];
  const online = state.stations.filter(s => s.connected).length;
  const inside = state.sessions.length;
  const open = (alerts || []).filter(a => !a.Acked && !a.acked).length;
  const name = id => (state.users.find(u => u.id === id) || {}).display_name || `#${id}`;
  $("#home-stats").innerHTML = `
    <button class="stat" data-go="overview"><b>${online}<small> / ${state.stations.length}</small></b><span>עמדות דולקות</span></button>
    <button class="stat" data-go="overview"><b>${inside}</b><span>אנשים בפנים עכשיו</span></button>
    <button class="stat ${open ? "attn" : ""}" data-go="alerts"><b>${open}</b><span>התראות שלא טופלו</span></button>`;
  $("#home-inside").innerHTML = inside ? state.sessions.map(s =>
    `<div class="who-row"><span>${userTag(s.UserID, name(s.UserID))}</span><span class="muted">${stationTag(s.StationID)} · ${s.State === "lobby" ? "באזור האישי" : fmtDur(s.SecondsUsed)}</span>${can("remote_view") ? ` <button class="link" data-live="${esc(s.StationID)}">📺 מסך חי</button>` : ""}</div>`).join("")
    : `<p class="muted">אף אחד לא משתמש בעמדות כרגע.</p>`;
  $$("#tab-home [data-go]").forEach(b => b.onclick = () => showTab(b.dataset.go));
  $$("#tab-home [data-live]").forEach(b => b.onclick = () => openRemote(b.dataset.live));
};

document.addEventListener("click", async e => {
  const b = e.target.closest("[data-home]");
  if (!b) return;
  const act = b.dataset.home;
  if (act === "add-user") {
    if (!state.groups || !state.groups.length) state.groups = await api("GET", "groups").catch(() => []) || [];
    $("#btn-add-user").click();
  } else if (act === "topup") {
    if (!state.users || !state.users.length) state.users = await api("GET", "users");
    const opts = state.users.filter(u => u.active).map(u => [u.id, `${u.display_name} (${u.national_id})`]);
    if (!opts.length) { toast("אין משתמשים עדיין", true); return; }
    dialog("טעינת יתרה — למי?", [{ name: "uid", label: "משתמש", type: "select", options: opts }], async v => { setTimeout(() => topup(+v.uid), 50); }, "המשך");
  } else if (act === "message") {
    dialog("הודעה לכל העמדות", [{ name: "text", label: "מה לכתוב? (מופיע על המסך בכל עמדה מחוברת)", required: true }],
      v => sendAll("SendMessage", { text: v.text }, "ההודעה נשלחה ל-{n} עמדות"), "שליחה");
  } else if (act === "lock") {
    dialog("נעילת כל העמדות", [{ html: "<p>כל העמדות המחוברות יינעלו. מי שבפנים יראה מסך נעול.</p>" }],
      () => sendAll("LockStation", undefined, "{n} עמדות ננעלו").then(loaders.home), "נעילה");
  } else if (act === "unlock") {
    run(() => sendAll("UnlockStation", undefined, "{n} עמדות שוחררו")).then(loaders.home);
  } else if (act === "find") {
    showTab("users");
    setTimeout(() => $("#user-search").focus(), 300);
  } else if (act === "live") {
    const on = (state.stations || []).filter(x => x.connected).map(x => x.StationID);
    if (!on.length) { toast("אין עמדה מחוברת", true); return; }
    if (on.length === 1) { openRemote(on[0]); return; }
    dialog("מסך חי — איזו עמדה?", [{ name: "st", label: "עמדה", type: "select", options: on.map(x => [x, x]) }],
      async v => { setTimeout(() => openRemote(v.st), 50); }, "המשך");
  } else if (act === "stations") {
    showTab("overview");
  }
});

// start on the home page
if (!location.hash || location.hash === "#") history.replaceState(null, "", "#home");
setInterval(() => { if (location.hash.slice(1) === "home" && !$("#app").classList.contains("hidden") && !document.querySelector("dialog[open]")) loaders.home().catch(() => { }); }, 15000);
