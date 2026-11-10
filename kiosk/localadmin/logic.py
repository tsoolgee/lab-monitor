"""Pure logic of the local admin tool (unit-tested)."""
from __future__ import annotations

from kiosk.shell.client import PipeClient, ServiceError
from kiosk.shell import texts

MIN_LEN = 6

ERRORS = {
    **texts.ERRORS,
    "forbidden": "יש להריץ את הכלי כמנהל (Run as administrator)",
    "password_too_short": f"הסיסמה החדשה קצרה מדי (לפחות {MIN_LEN} תווים)",
    "mismatch": "הסיסמאות החדשות אינן זהות",
    "same": "הסיסמה החדשה זהה לישנה",
}


def validate_new(old: str, new: str, again: str) -> str | None:
    """Return an error code for the form, or None if it may be sent."""
    if len(new) < MIN_LEN:
        return "password_too_short"
    if new != again:
        return "mismatch"
    if new == old:
        return "same"
    return None


def change_exit_password(client: PipeClient, old: str, new: str, again: str, by: str) -> str | None:
    """Validate and send; returns an error code or None on success."""
    err = validate_new(old, new, again)
    if err:
        return err
    try:
        client.call("change_exit_password", old=old, new=new, by=by[:100])
    except ServiceError as e:
        return e.code
    return None


def status_lines(state: dict | None) -> list[str]:
    if not state:
        return ["שירות העמדה לא זמין"]
    mode = {"online": "מחובר לשרת", "offline": "אין חיבור לשרת"}.get(state.get("mode", ""), state.get("mode", ""))
    lines = [f"עמדה {state.get('station_id', '')}", f"מצב: {mode}"]
    if state.get("locked"):
        lines.append("העמדה נעולה על ידי האחראי")
    if state.get("maintenance"):
        lines.append("העמדה במצב תחזוקה")
    sess = state.get("session")
    lines.append(f"משתמש מחובר: {sess.get('display_name', '')}" if sess else "אין משתמש מחובר")
    lines.append("סיסמת יציאה: מוגדרת" if state.get("exit_enabled") else "סיסמת יציאה: לא הוגדרה")
    return lines


def error_text(code: str) -> str:
    return ERRORS.get(code, texts.error_text(code))
