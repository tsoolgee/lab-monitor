// Clickable tags for users and stations (everywhere a name appears), and the
// "requests" page: conversations with users from the personal area, per user,
// with the whole history. Loaded after app.js.
"use strict";

// ---------- tags ----------
function userTag(id, name) {
  if (!id) return esc(name || "");
  return `<button type="button" class="tag tag-user" data-go-user="${+id}" title="פתיחת המשתמש">👤 ${esc(name || "#" + id)}</button>`;
}
function stationTag(id) {
  if (!id) return "";
  return `<button type="button" class="tag tag-station" data-go-station="${esc(id)}" title="מה קרה בעמדה">🖥️ ${esc(id)}</button>`;
}
async function goUser(id) {
  let u = (state.users || []).find(x => x.id === id);
  if (!u) { state.users = await api("GET", "users"); u = state.users.find(x => x.id === id); }
  if (!u) { toast("המשתמש לא נמצא", true); return; }
  if (!state.groups || !state.groups.length) state.groups = await api("GET", "groups").catch(() => []) || [];
  editUser(u);
}
document.addEventListener("click", e => {
  const u = e.target.closest("[data-go-user]");
  if (u) { e.preventDefault(); e.stopPropagation(); if (document.querySelector("#dlg[open]")) $("#dlg").close(); goUser(+u.dataset.goUser); return; }
  const s = e.target.closest("[data-go-station]");
  if (s) { e.preventDefault(); e.stopPropagation(); if (document.querySelector("#dlg[open]")) $("#dlg").close(); showActivity(s.dataset.goStation); }
}, true);

// ---------- requests (conversations with users) ----------
loaders.requests = async () => {
  const th = await api("GET", "chat/threads") || [];
  const waiting = th.reduce((n, t) => n + (t.waiting ? 1 : 0), 0);
  setRequestsBadge(waiting);
  $("#req-table").innerHTML = table([
    ["משתמש", t => userTag(t.user_id, t.display_name) + (t.national_id ? `<div class="muted small">${esc(t.national_id)}</div>` : "")],
    ["עמדה", t => stationTag(t.station_id)],
    ["הודעה אחרונה", t => `<span class="${t.last_from_admin ? "muted" : ""}">${t.last_from_admin ? "אתה: " : ""}${esc(t.last_text.slice(0, 90))}${t.last_text.length > 90 ? "…" : ""}</span>`],
    ["מתי", t => fmtTime(t.last_ts)],
    ["", t => (t.waiting ? `<span class="pill warning">${t.waiting} מחכות לתשובה</span> ` : "") + `<button class="link" data-req="${t.user_id}">פתיחה</button>`],
  ], th, "אין פניות עדיין. משתמשים פונים מהאזור האישי בעמדה.");
  $$("[data-req]").forEach(b => b.onclick = () => {
    const t = th.find(x => x.user_id === +b.dataset.req);
    openUserChat(t.user_id, t.display_name);
  });
};

function setRequestsBadge(n) {
  const b = $("#req-count");
  if (!b) return;
  b.textContent = n; b.classList.toggle("hidden", !n);
}

async function openUserChat(uid, name) {
  const dlg = h(`<dialog class="chat"><div class="toolbar"><b>שיחה עם</b> ${userTag(uid, name)}<span class="spacer"></span><button data-close>סגירה</button></div>
    <div class="chat-log" data-log></div>
    ${can("commands") ? `<form class="chat-send"><input name="t" placeholder="תשובה…" autocomplete="off" maxlength="2000"><button class="primary">שליחה</button></form>
      <p class="muted small" data-where></p>` : ""}</dialog>`);
  document.body.append(dlg);
  const log = $("[data-log]", dlg);
  const reload = async () => {
    const msgs = await api("GET", `users/${uid}/chat`);
    log.innerHTML = msgs.length ? msgs.map(m => `<div class="msg ${m.from_admin ? "admin" : "user"}"><div class="who">${esc(m.author)} · ${fmtTime(m.ts)}${m.station_id ? " · " + stationTag(m.station_id) : ""}</div><div>${esc(m.text)}</div></div>`).join("")
      : `<p class="muted">אין הודעות</p>`;
    log.scrollTop = log.scrollHeight;
  };
  const form = $("form", dlg);
  if (form) form.onsubmit = async e => {
    e.preventDefault();
    const t = form.t.value.trim();
    if (!t) return;
    try {
      const r = await api("POST", `users/${uid}/chat`, { text: t });
      form.t.value = "";
      $("[data-where]", dlg).textContent = r.delivered ? `נשלח למסך בעמדה ${r.station}.` : "המשתמש לא מחובר עכשיו. התשובה תחכה לו באזור האישי בכניסה הבאה.";
      await reload();
    } catch (err) { toast(err.message, true); }
  };
  const close = () => { clearInterval(timer); window.userChatOpen = null; dlg.remove(); loaders.requests().catch(() => { }); };
  $("[data-close]", dlg).onclick = close;
  dlg.addEventListener("cancel", e => { e.preventDefault(); close(); });
  dlg.showModal();
  await reload();
  const timer = setInterval(() => reload().catch(() => { }), 15000); // live events reload it at once; this is a safety net
  window.userChatOpen = { reload: () => reload().catch(() => { }) };
  if (form) form.t.focus();
}

// the badge in the menu stays current
async function refreshRequests() {
  try { const th = await api("GET", "chat/threads"); setRequestsBadge((th || []).filter(t => t.waiting).length); } catch { }
}
setInterval(() => { if (!$("#app").classList.contains("hidden")) refreshRequests(); }, 20000);
setTimeout(() => { if (!$("#app").classList.contains("hidden")) refreshRequests(); }, 2500);
