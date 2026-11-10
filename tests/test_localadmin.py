from kiosk.localadmin import logic
from kiosk.shell.client import PipeClient
from tests.test_shell import FakePipe


def test_validate():
    assert logic.validate_new("old123", "abc", "abc") == "password_too_short"
    assert logic.validate_new("old123", "abcdef", "abcdeg") == "mismatch"
    assert logic.validate_new("abcdef", "abcdef", "abcdef") == "same"
    assert logic.validate_new("old123", "new456", "new456") is None


def test_change_sends_and_maps_errors():
    def h(req):
        if req["params"]["old"] != "right1":
            return {"error": "bad_exit_password"}
        return {"result": None}
    pipe = FakePipe(h)
    c = PipeClient(opener=lambda: pipe)
    assert logic.change_exit_password(c, "wrong1", "new456", "new456", "me") == "bad_exit_password"
    assert logic.change_exit_password(c, "right1", "new456", "new456", "me") is None
    assert pipe.requests[-1]["params"] == {"old": "right1", "new": "new456", "by": "me"}
    assert logic.change_exit_password(c, "right1", "x", "x", "me") == "password_too_short"
    assert len(pipe.requests) == 2  # invalid form never reaches the service
    assert "מנהל" in logic.error_text("forbidden")


def test_status_lines():
    assert logic.status_lines(None) == ["שירות העמדה לא זמין"]
    lines = logic.status_lines({"station_id": "LAB-01", "mode": "online", "exit_enabled": True, "session": {"display_name": "דן"}})
    assert "מצב: מחובר לשרת" in lines and "משתמש מחובר: דן" in lines and "סיסמת יציאה: מוגדרת" in lines
