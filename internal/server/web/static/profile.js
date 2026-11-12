// Admin profiles: "my profile" (details + who may see each one) and the
// "team" page (every admin, with what my level may see). Loaded after app.js.
"use strict";

const PROFILE_FIELDS = [["full_name", "שם מלא"], ["phone", "טלפון"], ["email", "מייל"], ["job", "תפקיד בארגון"], ["notes", "הערות"]];
const PROFILE_SEE = [["ReadOnly", "כל המנהלים"], ["Support", "תמיכה ומעלה"], ["Operator", "מפעילים ומעלה"], ["SuperAdmin", "מנהלי-על בלבד"], ["self", "רק אני"]];

async function myProfileDialog() {
  const p = await api("GET", "me/profile");
  const f = p.fields || {};
  const row = ([k, label]) => `<div class="profrow">
      <label>${label}<input name="v_${k}" value="${esc((f[k] || {}).v || "")}" ${k === "phone" || k === "email" ? 'dir="ltr"' : ""} maxlength="300"></label>
      <label>מי רואה<select name="s_${k}">${PROFILE_SEE.map(([v, t]) => `<option value="${v}" ${((f[k] || {}).see || "ReadOnly") === v ? "selected" : ""}>${t}</option>`).join("")}</select></label>
    </div>`;
  dialog("הפרופיל שלי", [
    { html: `<p class="muted small">שם המשתמש שלך: <b class="ltr">${esc(p.username)}</b> (רואים אותו רק בלוח). לכל פרט בוחרים מאיזו רמת הרשאה מנהלים אחרים יראו אותו.</p>` },
    { name: "display_name", label: "שם תצוגה — מה שהמשתמשים בעמדות רואים (בצ'אט ולידי העכבר)", value: p.display_name || "", placeholder: p.shown_name },
    { html: PROFILE_FIELDS.map(row).join("") },
  ], async v => {
    const fields = {};
    for (const [k] of PROFILE_FIELDS) fields[k] = { v: v["v_" + k] || "", see: v["s_" + k] || "ReadOnly" };
    await api("PUT", "me/profile", { display_name: v.display_name, fields });
    toast("הפרופיל נשמר");
    if ((location.hash.slice(1) || "") === "team") loaders.team();
  }, "שמירה");
  $("#dlg").classList.add("wide");
  $("#dlg").addEventListener("close", () => $("#dlg").classList.remove("wide"), { once: true });
}
$("#btn-myprofile").onclick = () => myProfileDialog().catch(e => toast(e.message, true));

loaders.team = async () => {
  const team = await api("GET", "team");
  $("#team-grid").innerHTML = team.map(m => `<div class="card member">
      <div class="toolbar"><b>${esc(m.fields.full_name || m.display_name)}</b>${m.me ? ' <span class="pill success">אני</span>' : ""}${m.disabled ? ' <span class="pill">מושבת</span>' : ""}
        <span class="spacer"></span><span class="pill">${esc(ROLE[m.role] || m.role)}</span></div>
      <div class="muted small">שם משתמש: <span class="ltr">${esc(m.username)}</span> · שם תצוגה: ${esc(m.display_name)}</div>
      ${PROFILE_FIELDS.filter(([k]) => k !== "full_name" && m.fields[k]).map(([k, l]) => `<div><span class="muted">${l}:</span> <span ${k === "phone" || k === "email" ? 'class="ltr"' : ""}>${esc(m.fields[k])}</span></div>`).join("")}
      <div class="muted small">כניסה אחרונה: ${m.last_login ? fmtTime(m.last_login) : "—"}</div>
      ${m.me ? `<button class="link" data-editme>עריכת הפרופיל שלי</button>` : ""}
    </div>`).join("");
  $$("[data-editme]").forEach(b => b.onclick = () => myProfileDialog());
};
