"""Agent orchestration: lock -> identify -> monitor + capture -> logout, repeat.

This is the user-session worker. On the real deployment it is launched by the
protected SYSTEM service (see install.ps1); the service is what a standard user
cannot stop or delete. Run/test this on the target machine — not here.
"""
from __future__ import annotations
import datetime as dt
import threading

import os
import config
from matcher import DEFAULT_ALWAYS_BLOCK
from directory import Directory
from lockscreen import LoginGate

# Fixed master unlock. Entered as BOTH the ת.ז. and the password on the login
# screen it drops to the desktop and stops monitoring, so the room can never be
# stuck. Hard-coded on purpose (not configurable). Other safety nets: the
# Windows Administrator account and Safe Mode.
ADMIN_MASTER_CODE = "12120000"


def _now_iso() -> str:
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")


class Agent:
    def __init__(self):
        config.ensure_dirs()
        self.cfg = config.load()
        self.sync = self._make_sync()
        self.directory = Directory(os.path.join(config.DATA_DIR, "directory-cache.json"), config.BASE_PROFILE)
        if self.sync:
            self.directory.refresh_from_sheet(self.sync)

    def _make_sync(self):
        import cloudsync
        try:
            return cloudsync.from_config(self.cfg)
        except Exception:
            return None

    def _log_event(self, station, user, info, decision):
        if self.sync:
            try:
                self.sync.log_event(station, user, info.file_name, info.path, decision, _now_iso())
                return
            except Exception:
                pass
        self._queue("event", [station, user, info.file_name, info.path, decision, _now_iso()])

    def _queue(self, kind, row):
        import json, os
        path = os.path.join(config.QUEUE_DIR, f"{kind}.jsonl")
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    def run_forever(self):
        self._admin_exit = False
        self._start_heartbeat()
        while not self._admin_exit:
            self._one_session()

    def _start_heartbeat(self):
        if not self.sync:
            return
        station = self.cfg["station_id"]
        interval = self.cfg["heartbeat_seconds"]

        def loop():
            first = True
            while True:
                try:
                    self.sync.heartbeat(station, "הדלקה" if first else "alive", _now_iso())
                    first = False
                except Exception:
                    pass
                threading.Event().wait(interval)

        threading.Thread(target=loop, daemon=True).start()

    def _admin_check(self, national_id, password):
        """Master unlock — FIXED and hard-coded (not configurable): enter the master
code as BOTH the ת.ז. and the password. Returns a special user dict the caller
treats as 'drop to desktop and stop', so the room is never stuck."""
        import hmac
        nid = "".join(c for c in str(national_id or "") if c.isdigit())
        if hmac.compare_digest(nid, ADMIN_MASTER_CODE) and hmac.compare_digest(str(password), ADMIN_MASTER_CODE):
            return {"admin": True, "name": "מנהל"}
        return None

    def _one_session(self):
        # re-read the Sheet before each login so new users / password changes apply
        if self.sync:
            self.directory.refresh_from_sheet(self.sync)

        def _validate(nid, pw):
            return self._admin_check(nid, pw) or self.directory.validate(nid, pw)

        gate = LoginGate(_validate, self.cfg["station_id"])
        user = gate.run()
        if not user:
            return
        if user.get("admin"):
            # master code: unlock the desktop and stop monitoring until the
            # service restarts the agent (next boot)
            self._admin_exit = True
            return
        station, name = self.cfg["station_id"], user.get("name", user.get("id"))
        login_iso = _now_iso()
        profile = self.directory.profile_for(user)
        if self.sync:
            try: self.sync.log_session_open(station, name, login_iso)
            except Exception: self._queue("session", ["open", station, name, login_iso])
        else:
            self._queue("session", ["open", station, name, login_iso])

        stop = threading.Event()
        end_reason = {"v": "logout"}
        t_cap = threading.Thread(target=self._capture_loop, args=(station, name, stop), daemon=True)
        t_mon = threading.Thread(target=self._monitor_loop, args=(station, name, profile, stop), daemon=True)
        t_cap.start(); t_mon.start()
        try:
            # the floating bar blocks until "יציאה" is pressed or the idle
            # timeout fires; then the session is closed below
            from float_button import FloatingBar
            def _do_logout(reason):
                end_reason["v"] = reason
                stop.set()

            FloatingBar(name, _do_logout, self.cfg["idle_logout_minutes"]).run()
        finally:
            stop.set()
            reason = end_reason["v"]
            logout_iso = _now_iso()
            if self.sync:
                try: self.sync.log_session_close(station, name, login_iso, logout_iso, reason)
                except Exception: self._queue("session", ["close", station, name, login_iso, logout_iso, reason])
            else:
                self._queue("session", ["close", station, name, login_iso, logout_iso, reason])

    def _capture_loop(self, station, user, stop: threading.Event):
        import capture
        interval = self.cfg["capture_interval_seconds"]
        while not stop.is_set():
            try:
                data, w, h = capture.grab_webp(self.cfg["image_quality"])
                ts = dt.datetime.now()
                fname = ts.strftime("%Y-%m-%d_%H-%M-%S") + ".webp"
                if self.sync:
                    # Drive: per-user folder, file name = date + time
                    try:
                        self.sync.upload_screenshot(data, fname, station=station, user=user,
                                                    ts=ts.astimezone().isoformat(timespec="seconds"))
                    except Exception:
                        self._queue_bytes(f"{user}_{fname}", data)
                else:
                    self._queue_bytes(f"{user}_{fname}", data)
            except Exception:
                pass
            stop.wait(interval)

    def _queue_bytes(self, name, data):
        import os
        path = os.path.join(config.QUEUE_DIR, name.replace("/", "_"))
        with open(path, "wb") as f:
            f.write(data)

    def _monitor_loop(self, station, name, profile: AppProfile, stop: threading.Event):
        import monitor
        monitor.watch(
            profile,
            on_event=lambda info, decision, reason: self._log_event(station, name, info, decision),
            should_stop=stop.is_set,
            always_block=DEFAULT_ALWAYS_BLOCK,
        )


if __name__ == "__main__":
    Agent().run_forever()
