"""Hebrew texts and formatting for the Shell (pure functions, unit-tested)."""
from __future__ import annotations

ERRORS = {
    "bad_credentials": "תעודת זהות או סיסמה שגויים",
    "locked": "החשבון נעול זמנית אחרי כמה ניסיונות שגויים. נסו שוב בעוד כמה דקות",
    "inactive": "החשבון אינו פעיל. פנו לאחראי",
    "not_yet_valid": "החשבון עוד לא פעיל",
    "expired": "תוקף החשבון פג. פנו לאחראי",
    "no_time": "לא נשאר זמן בחשבון. פנו לאחראי לטעינה",
    "quota_exceeded": "ניצלתם את המכסה לתקופה הזו",
    "no_credit": "אין מספיק יתרה",
    "bad_text": "ההודעה ריקה או ארוכה מדי",
    "already_logged_in": "אתם כבר מחוברים בעמדה אחרת",
    "lobby_timeout": "עבר הזמן באזור האישי",
    "station_unavailable": "העמדה לא זמינה כרגע",
    "outside_hours": "השימוש בעמדות אינו אפשרי בשעה זו",
    "offline": "אין חיבור לשרת — לא ניתן להיכנס כרגע",
    "station_locked": "העמדה נעולה",
    "station_busy": "העמדה תפוסה",
    "rate_limited": "יותר מדי ניסיונות. המתינו דקה",
    "service_unavailable": "שירות העמדה לא זמין. פנו לאחראי",
    "bad_exit_password": "סיסמה שגויה",
    "exit_disabled": "לא הוגדרה סיסמת יציאה",
    "app_not_allowed": "התוכנה אינה מורשית",
    "launch_failed": "הפעלת התוכנה נכשלה",
    "no_session": "אין סשן פעיל",
    "forbidden": "הפעולה אינה מורשית",
    "bad_sheets": "מספר דפים בין 1 ל-500",
    "updating": "העמדה בעדכון כרגע — נסו שוב בעוד כמה דקות",
    "not_installed": "התוכנה לא מותקנת בעמדה",
    "not_in_maintenance": "אפשר רק כשהעמדה פתוחה לתחזוקה",
    "print_failed": "החיוב נכשל. נסו שוב או פנו לאחראי",
}

END_REASONS = {
    "time_expired": "הזמן נגמר",
    "closing_hours": "העמדה נסגרה לפי שעות הפעילות",
    "admin_forced": "הסשן נסגר על ידי האחראי",
    "station_offline": "החיבור לשרת אבד והסשן נסגר",
    "logout": "",
}


def error_text(code) -> str:
    code = str(getattr(code, "code", code))  # a ServiceError or its code
    return ERRORS.get(code, "שגיאה (" + code + ")")


def fmt_remaining(sec: int | None) -> str:
    """'1:05:09' or '12:30' (minutes:seconds under an hour)."""
    if sec is None:
        return "—"
    sec = max(0, int(sec))
    h, rem = divmod(sec, 3600)
    m, s = divmod(rem, 60)
    return f"{h}:{m:02d}:{s:02d}" if h else f"{m}:{s:02d}"


def fmt_duration(sec: int | None) -> str:
    """Human Hebrew without trailing punctuation (Tk's bidi moves it): '1 שעות ו-20 דקות'."""
    if sec is None:
        return "—"
    sec = max(0, int(sec))
    h, m = sec // 3600, (sec % 3600) // 60
    hs = "שעה אחת" if h == 1 else f"{h} שעות"
    ms = "דקה אחת" if m == 1 else f"{m} דקות"
    if h and m:
        return f"{hs} ו-{ms}"
    if h:
        return hs
    return ms


def fmt_money(agorot: int | None) -> str:
    return "—" if agorot is None else f"{agorot / 100:.2f} ₪"


QUOTA_NAMES = {"daily": "היום", "weekly": "השבוע", "monthly": "החודש", "total": "סך הכול"}


def quota_lines(quotas: list[dict] | None) -> list[str]:
    out = []
    for q in quotas or []:
        name = QUOTA_NAMES.get(q.get("kind", ""), q.get("kind", ""))
        out.append(f"{name}: נוצלו {fmt_duration(q.get('used_sec'))} מתוך {fmt_duration(q.get('limit_sec'))}")
    return out


def screen_for(state: dict | None) -> str:
    """Which screen the Shell shows for a service snapshot."""
    if state is None:
        return "unavailable"
    if state.get("updating"):
        return "updating"
    if state.get("maintenance"):
        return "hidden"  # F8 exit or admin maintenance: the desktop is available
    if state.get("locked"):
        return "locked"
    sess = state.get("session")
    if not sess:
        return "login"
    if sess.get("lobby"):
        return "lobby"
    return "bar"


WARN_AT = (60, 120, 300)  # seconds before the end: 1, 2 and 5 minutes


def chat_history_line(m: dict) -> str:
    """A line of the conversation with the administrator, with its date."""
    import time
    when = time.strftime("%d/%m %H:%M", time.localtime(m.get("ts") or 0))
    who = "האחראי" if m.get("from_admin") else "אני"
    return f"{who} ({when}): {m.get('text', '')}"


def self_print_text(sheets: int, r: dict) -> str:
    """After a self-charge for printing."""
    paid = (r.get("agorot") or 0) / 100
    left = (r.get("left") or 0) / 100
    if paid <= 0:
        return f"נרשמו {sheets} דפים. ההדפסה בחינם."
    return f"חויבו {paid:.2f} ₪ על {sheets} דפים.\nיתרה: {left:.2f} ₪"


def input_lock_text(until: int, while_remote: bool = False) -> str:
    """The mouse and keyboard were locked by the administrator."""
    import time
    if while_remote:
        return "האחראי עובד על העמדה מרחוק. העכבר והמקלדת נעולים עד שיסיים."
    return f"העכבר והמקלדת נעולים על ידי האחראי עד {time.strftime('%H:%M', time.localtime(until))}."


UPDATE_MAX_MINUTES = 10  # longer than any update should take


def updating_text(station_id: str) -> str:
    """The screen while the station installs an update."""
    who = f" ומסרו את מספר העמדה: {station_id}" if station_id else ""
    return (f"העמדה בעדכון ולכן אינה פעילה כרגע.\n\n"
            f"אם המסך הזה נשאר יותר מ-{UPDATE_MAX_MINUTES} דקות, פנו למנהלים{who}.")


def station_footer(state: dict | None) -> str:
    """ "עמדה PC-01 · גרסה 0.0.19" for the corner of the screen."""
    st = state or {}
    parts = []
    if st.get("station_id"):
        parts.append(f"עמדה {st['station_id']}")
    if st.get("version"):
        parts.append(f"גרסה {st['version']}")
    return " · ".join(parts)


def id_complete(text: str) -> bool:
    """A full Israeli ID number was typed (9 digits): move on to the password."""
    t = (text or "").strip()
    return len(t) == 9 and t.isdigit()


def status_pill(state: dict | None) -> tuple[str, bool]:
    """The small tag at the top of the login card: (text, ok). Not ok = no server."""
    st = state or {}
    if st.get("mode") == "offline":
        return "אין חיבור לשרת", False
    if st.get("show_station_id", True) and st.get("station_id"):
        return f"עמדה {st['station_id']}", True
    return "עמדה פעילה", True


def lobby_rows(lines: list[str]) -> list[tuple[str, str]]:
    """'זמן בחשבון: 2 שעות' → ('זמן בחשבון', '2 שעות') for the personal-area box.
    A line without ': ' comes back as (line, '') (a note across the box)."""
    out = []
    for line in lines:
        label, sep, value = line.partition(": ")
        out.append((label, value) if sep else (line, ""))
    return out


def login_title(state: dict | None) -> str:
    """The login screen's title (set in the panel)."""
    t = ((state or {}).get("login_title") or "").strip()
    return t or "חדר מחשבים — כניסה"


def warning_for(remaining: int, already: set[int]) -> int | None:
    """Return a threshold (300/120/60 seconds) to warn about once, else None."""
    for t in WARN_AT:
        if remaining <= t and t not in already:
            return t
    return None


def warning_text(threshold: int, closing: bool) -> str:
    """The warning before the station locks: closing time or the user's own time."""
    when = "בעוד דקה" if threshold <= 60 else f"בעוד {threshold // 60} דקות"
    if closing:
        return f"העמדה נסגרת {when} (שעות הפעילות).\nשמרו את העבודה."
    return f"הזמן שלכם נגמר {when} והעמדה תינעל.\nשמרו את העבודה."


def concurrent_question(detail: dict) -> tuple[str, bool]:
    """Text for "already logged in at another station" and whether to offer disconnecting it."""
    st = detail.get("station") or "אחרת"
    name = st if str(st).startswith("עמדה") else f"עמדה {st}"
    if detail.get("can_takeover"):
        return f"אתם כבר מחוברים ב{name}.\nלנתק שם ולהיכנס כאן?", True
    return f"אתם כבר מחוברים ב{name}.\nצאו שם לפני שנכנסים כאן.", False
