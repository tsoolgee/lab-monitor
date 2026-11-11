// The activity log of one station: who logged in and out, programs that ran or
// were blocked, leaving / returning to the kiosk, commands, chat, printing.
// Loaded after app.js (uses its helpers and label maps).
"use strict";

const SEC_TEXT = {
  kiosk_exit: "🔓 יציאה מהקיוסק (F8)", kiosk_relock: "🔒 הנעילה הוחזרה", exit_failed: "⚠️ סיסמת יציאה שגויה",
  shell_down: "⚠️ מסך הקיוסק נסגר והופעל מחדש", network_loss_reboot: "🔁 אותחלה כי לא היה חיבור לשרת",
};
const ACT_GROUPS = {
  all: null,
  users: ["login", "enter", "logout"],
  apps: ["app_start", "app_end", "app_blocked"],
  kiosk: ["security", "command", "remote_start", "remote_stop", "quarantine"],
  talk: ["chat_admin", "chat_user", "print"],
  net: ["connected", "disconnected"],
};

function activityText(it) {
  const x = (() => { try { return JSON.parse(it.extra || "{}"); } catch { return {}; } })();
  switch (it.kind) {
    case "login": return "👤 כניסת משתמש";
    case "enter": return "▶️ נכנס למחשב (מהאזור האישי)";
    case "logout": return `⏏️ יציאת משתמש — ${END[it.detail] || esc(it.detail || "")} · ${fmtDur(x.seconds || 0)}${x.agorot ? " · " + fmtMoney(x.agorot) : ""}`;
    case "app_start": return `🟢 נפתחה: <b>${esc(it.detail)}</b>`;
    case "app_end": return `⚪ נסגרה: ${esc(it.detail)}${+it.extra ? ` <span class="muted">(${fmtDur(+it.extra)})</span>` : ""}`;
    case "app_blocked": return `⛔ נחסמה: ${esc(it.detail)}`;
    case "security": return SEC_TEXT[it.detail] || `⚠️ ${ALERT[it.detail] || esc(it.detail)}`;
    case "command": return `🛠️ פקודה: ${CMD[it.detail] || esc(it.detail)} — ${CMD_STATUS[x.status] || esc(x.status || "")}`;
    case "chat_admin": return `💬 הודעה מ-${esc(it.user)}: ${esc(it.detail)}`;
    case "chat_user": return `💬 תשובה: ${esc(it.detail)}`;
    case "print": return `🖨️ הדפסה: ${x.sheets || "?"} דפים${x.color ? " בצבע" : ""} · ${fmtMoney(x.agorot || 0)}`;
    case "connected": return "🔌 התחברה לשרת";
    case "disconnected": return "🔌 התנתקה מהשרת";
    case "remote_start": return "🖥️ צפייה / שליטה מרחוק התחילה";
    case "remote_stop": return "🖥️ שליטה מרחוק הסתיימה";
    case "quarantine": return "🚫 הסגר";
  }
  return esc(it.kind);
}

async function showActivity(station) {
  const dlg = h(`<dialog class="activity"><div class="toolbar"><b>פעילות — ${esc(station)}</b>
      <select data-days><option value="1">היום</option><option value="7" selected>7 ימים</option><option value="30">30 יום</option><option value="90">90 יום</option></select>
      <select data-group><option value="all">הכל (בלי חיבורים לשרת)</option><option value="users">כניסות ויציאות</option><option value="apps">תוכנות</option>
        <option value="kiosk">קיוסק ופקודות</option><option value="talk">צ'אט והדפסה</option><option value="net">חיבורים לשרת</option></select>
      <span class="spacer"></span><button data-close>סגירה</button></div>
    <div data-list class="activity-list"><p class="muted">טוען…</p></div></dialog>`);
  document.body.append(dlg);
  const list = $("[data-list]", dlg), days = $("[data-days]", dlg), group = $("[data-group]", dlg);
  let items = [];
  const render = () => {
    const g = group.value;
    const show = items.filter(it => g === "all" ? !ACT_GROUPS.net.includes(it.kind) : ACT_GROUPS[g].includes(it.kind));
    let lastDay = "";
    list.innerHTML = show.length ? `<table><tbody>${show.map(it => {
      const d = new Date(it.ts * 1000);
      const day = d.toLocaleDateString("he-IL", { weekday: "long", day: "numeric", month: "numeric" });
      const head = day !== lastDay ? `<tr class="day"><td colspan="3">${day}</td></tr>` : "";
      lastDay = day;
      return head + `<tr class="k-${it.kind}"><td class="t">${d.toLocaleTimeString("he-IL", { hour: "2-digit", minute: "2-digit", second: "2-digit" })}</td>
        <td>${activityText(it)}</td><td class="muted">${esc(it.kind === "chat_admin" ? "" : it.user || "")}</td></tr>`;
    }).join("")}</tbody></table>` : `<p class="muted">אין פעילות בתקופה הזו</p>`;
  };
  const load = async () => {
    try { items = await api("GET", `stations/${encodeURIComponent(station)}/timeline?days=${days.value}`); render(); }
    catch (e) { list.innerHTML = `<p class="error">${esc(e.message)}</p>`; }
  };
  days.onchange = load;
  group.onchange = render;
  const close = () => dlg.remove();
  $("[data-close]", dlg).onclick = close;
  dlg.addEventListener("cancel", e => { e.preventDefault(); close(); });
  dlg.showModal();
  await load();
}
