"""Shell logic without a GUI: pipe client protocol and screen/text decisions."""
import io
import json
import threading

import pytest

from kiosk.shell import texts
from kiosk.shell.client import PipeClient, ServiceError


class FakePipe(io.RawIOBase):
    """Answers each request line with a scripted response."""

    def __init__(self, handler):
        self.handler = handler
        self.out = b""
        self.requests = []

    def readable(self):
        return True

    def writable(self):
        return True

    def write(self, b):
        for line in bytes(b).splitlines():
            req = json.loads(line)
            self.requests.append(req)
            resp = self.handler(req)
            resp["id"] = req["id"]
            self.out += json.dumps(resp).encode() + b"\n"
        return len(b)

    def read(self, n=-1):
        chunk, self.out = self.out[:n], self.out[n:]
        return chunk


def test_call_result_and_error():
    def h(req):
        if req["method"] == "login" and req["params"]["password"] == "pw":
            return {"result": {"session_id": "s1"}}
        return {"error": "bad_credentials"}
    pipe = FakePipe(h)
    c = PipeClient(opener=lambda: pipe)
    assert c.call("login", national_id="1", password="pw") == {"session_id": "s1"}
    with pytest.raises(ServiceError) as e:
        c.call("login", national_id="1", password="x")
    assert e.value.code == "bad_credentials"
    assert pipe.requests[0]["params"]["national_id"] == "1"


def test_reconnect_then_unavailable():
    opened = []

    def opener():
        opened.append(1)
        raise OSError("no pipe")
    c = PipeClient(opener=opener)
    with pytest.raises(ServiceError) as e:
        c.call("snapshot")
    assert e.value.code == "service_unavailable" and len(opened) == 2


def test_concurrent_calls_stay_ordered():
    pipe = FakePipe(lambda req: {"result": req["params"]["n"]})
    c = PipeClient(opener=lambda: pipe)
    got = []

    def worker(i):
        got.append((i, c.call("echo", n=i)))
    ts = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert all(i == r for i, r in got) and len(got) == 20


def test_screen_for():
    assert texts.screen_for(None) == "unavailable"
    assert texts.screen_for({"maintenance": True, "locked": True}) == "hidden"
    assert texts.screen_for({"locked": True}) == "locked"
    assert texts.screen_for({}) == "login"
    assert texts.screen_for({"session": {"lobby": True}}) == "lobby"
    assert texts.screen_for({"session": {"lobby": False}}) == "bar"


def test_formatting():
    assert texts.fmt_remaining(3909) == "1:05:09"
    assert texts.fmt_remaining(750) == "12:30"
    assert texts.fmt_remaining(-5) == "0:00"
    assert texts.fmt_duration(4800) == "שעה אחת ו-20 דקות"
    assert texts.fmt_duration(7260) == "2 שעות ו-דקה אחת"
    assert texts.fmt_duration(2700) == "45 דקות"
    assert texts.fmt_money(1250) == "12.50 ₪"
    assert texts.error_text("bad_credentials").startswith("תעודת זהות")
    assert "weird" in texts.error_text("weird")
    assert texts.quota_lines([{"kind": "daily", "used_sec": 1800, "limit_sec": 3600}]) == ["היום: נוצלו 30 דקות מתוך שעה אחת"]


def test_warnings_once():
    seen = set()
    assert texts.warning_for(400, seen) is None
    assert texts.warning_for(290, seen) == 300
    seen.add(300)
    assert texts.warning_for(200, seen) is None
    assert texts.warning_for(119, seen) == 120
    seen.add(120)
    assert texts.warning_for(59, seen) == 60


def test_warning_texts():
    assert "בעוד 5 דקות" in texts.warning_text(300, False)
    assert "בעוד 2 דקות" in texts.warning_text(120, False)
    assert "בעוד דקה" in texts.warning_text(60, True) and "שעות הפעילות" in texts.warning_text(60, True)
    assert texts.END_REASONS["closing_hours"]


def test_concurrent_detail_and_text():
    pipe = FakePipe(lambda req: {"error": "already_logged_in", "detail": {"station": "5", "can_takeover": True}})
    c = PipeClient(opener=lambda: pipe)
    with pytest.raises(ServiceError) as e:
        c.call("login", national_id="1", password="x")
    assert e.value.detail["station"] == "5"
    text, offer = texts.concurrent_question(e.value.detail)
    assert "עמדה 5" in text and offer
    text, offer = texts.concurrent_question({"station": "עמדה 7", "can_takeover": False})
    assert "עמדה 7" in text and not offer and "עמדה עמדה" not in text


def test_desktop_folder_windows_and_retries():
    from kiosk.shell.desktop import Desktop, should_close, MAX_TRIES, RETRY_SEC
    assert should_close("CabinetWClass") and should_close("ExploreWClass")
    assert not should_close("Progman") and not should_close("Shell_TrayWnd") and not should_close("#32770")
    clock = [0.0]
    started = []
    d = Desktop(enabled=False, launch=lambda: started.append(1), now=lambda: clock[0])
    assert d.ensure() is False and d.close_folders() == 0  # off: nothing happens
    d.enabled = True
    d.running = lambda: False
    for i in range(10):
        d.ensure()
        clock[0] += RETRY_SEC / 2
    assert len(started) == MAX_TRIES  # gives up instead of looping
    d.reset()
    clock[0] += RETRY_SEC
    assert d.ensure() is True and len(started) == MAX_TRIES + 1


def test_tray_icon_image():
    from kiosk.shell import tray
    if tray.pystray is None:
        return
    img = tray._icon_image()
    assert img.size == (64, 64)


def test_tray_menu_items():
    from kiosk.shell.tray import menu_items
    acts = [a for _, a in menu_items({"panel_local": "https://10.0.0.5:8443/"})]
    assert acts[0] == "relock" and "local_admin" in acts and "panel_local" in acts
    assert "panel_public" not in acts and "restart_shell" in acts and "restart_all" in acts
    acts = [a for _, a in menu_items({"panel_local": "x", "panel_public": "https://admin.example"})]
    assert "panel_public" in acts


def test_error_text_accepts_error_objects():
    from kiosk.shell.client import ServiceError
    assert texts.error_text("no_time") == texts.ERRORS["no_time"]
    assert texts.error_text(ServiceError("no_time")) == texts.ERRORS["no_time"]
    assert "weird" in texts.error_text("weird")


def test_start_menu_keys():
    from kiosk.shell import startblock
    assert startblock.should_block(0x5B, False) and startblock.should_block(0x5C, False)
    assert startblock.should_block(0x1B, True) and not startblock.should_block(0x1B, False)
    assert not startblock.should_block(0x41, True)


def test_tray_menu_has_window():
    from kiosk.shell import tray
    acts = [a for _l, a in tray.menu_items({})]
    assert "relock" in acts and "show_window" in acts


def test_login_title():
    assert texts.login_title(None) == "חדר מחשבים — כניסה"
    assert texts.login_title({"login_title": "  "}) == "חדר מחשבים — כניסה"
    assert texts.login_title({"login_title": "בית המדרש — כניסה"}) == "בית המדרש — כניסה"


def test_local_exit_when_service_down(tmp_path):
    """F8 without the service: the password is checked against the hashes the service left."""
    from kiosk.shell import localexit
    # made by the Go service (passwd.Hash, light params) for the password "secret12"
    phc = "$argon2id$v=19$m=1024,t=1,p=1$c2FsdHNhbHRzYWx0c2FsdA$" + __import__("base64").b64encode(
        __import__("argon2").low_level.hash_secret_raw(b"secret12", b"saltsaltsaltsalt", time_cost=1, memory_cost=1024,
                                                       parallelism=1, hash_len=32, type=__import__("argon2").low_level.Type.ID)).decode().rstrip("=")
    p = tmp_path / "exit-cache.json"
    p.write_text(__import__("json").dumps({"hashes": [phc]}), encoding="utf-8")
    assert localexit.check("secret12", str(p)) == "ok"
    assert localexit.check("wrong", str(p)) == "bad"
    p.write_text('{"hashes": []}', encoding="utf-8")
    assert localexit.check("secret12", str(p)) == "disabled"
    assert localexit.check("secret12", str(tmp_path / "missing.json")) == "disabled"


def test_self_print_text():
    assert "חויבו 1.50 ₪ על 3 דפים" in texts.self_print_text(3, {"agorot": 150, "left": 850})
    assert "8.50" in texts.self_print_text(3, {"agorot": 150, "left": 850})
    assert "בחינם" in texts.self_print_text(2, {"agorot": 0})
    assert texts.error_text("bad_sheets")


def test_chat_history_line():
    line = texts.chat_history_line({"ts": 1794297600, "from_admin": True, "text": "בודק"})
    assert line.startswith("האחראי (") and line.endswith("): בודק")
    assert texts.chat_history_line({"ts": 1, "from_admin": False, "text": "x"}).startswith("אני (")


def test_id_complete():
    assert texts.id_complete("123456782") and texts.id_complete(" 123456782 ")
    assert not texts.id_complete("12345678") and not texts.id_complete("12345678a") and not texts.id_complete("")


def test_station_footer():
    assert texts.station_footer({"station_id": "PC-01", "version": "0.0.19"}) == "עמדה PC-01 · גרסה 0.0.19"
    assert texts.station_footer({"station_id": "PC-01"}) == "עמדה PC-01"
    assert texts.station_footer(None) == ""


def test_input_lock_text():
    assert texts.input_lock_text(1794297600).startswith("העכבר והמקלדת נעולים על ידי האחראי עד ")


def test_input_lock_while_remote_text():
    assert "עד שיסיים" in texts.input_lock_text(1, True)


def test_shell_log_handler_sends_lines():
    import logging, time
    from kiosk.shell import shelllog
    got = []

    class C:
        def call(self, method, **p):
            got.append((method, p.get("text")))
    h = shelllog.PipeLogHandler(lambda: C())
    lg = logging.getLogger("test.shelllog")
    lg.addHandler(h)
    lg.setLevel(logging.INFO)
    lg.warning("hello %s", "world")
    for _ in range(50):
        if got:
            break
        time.sleep(0.02)
    assert got == [("log", "WARNING hello world")]


def test_updating_screen():
    assert texts.screen_for({"updating": True, "session": None}) == "updating"
    s = texts.updating_text("PC-07")
    assert "בעדכון" in s and "10 דקות" in s and "PC-07" in s
    assert texts.error_text("updating")


def test_status_pill():
    assert texts.status_pill({"station_id": "PC-07"}) == ("עמדה PC-07", True)
    assert texts.status_pill({"station_id": "PC-07", "show_station_id": False}) == ("עמדה פעילה", True)
    assert texts.status_pill({"station_id": "PC-07", "mode": "offline"}) == ("אין חיבור לשרת", False)
    assert texts.status_pill(None) == ("עמדה פעילה", True)


def test_lobby_rows():
    assert texts.lobby_rows(["זמן בחשבון: 2 שעות", "היום: נוצלו 5 דקות מתוך שעה אחת", "בלי נקודתיים"]) == [
        ("זמן בחשבון", "2 שעות"), ("היום", "נוצלו 5 דקות מתוך שעה אחת"), ("בלי נקודתיים", "")]


def test_israeli_id_check_digit():
    from kiosk.shell.theme import israeli_id_ok, mix
    assert israeli_id_ok("123456782") and israeli_id_ok("000000018")
    assert not israeli_id_ok("123456789") and not israeli_id_ok("12345678") and not israeli_id_ok("12345678a")
    assert mix("#ffffff", "#000000", 0.5) == "#808080" and mix("#123456", "#abcdef", 1) == "#123456"
