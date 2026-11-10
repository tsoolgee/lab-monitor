"""Talks to the Google Apps Script Web App (see agent/appscript/Code.gs). No
service account, no credentials file — just the Web App URL and a shared secret.
The script, running in the owner's Google account, writes the Sheet and saves
screenshots to Drive.

NetFree note: the Web App lives on script.google.com / *.googleusercontent.com
(Google domains, allowed by NetFree). `truststore` makes Python trust NetFree's
TLS-interception certificate via the Windows cert store.
"""
from __future__ import annotations
import base64
import time

try:
    import truststore
    truststore.inject_into_ssl()
except Exception:
    pass

import requests

DIRECTORY_TTL = 20  # seconds; the login screen reads the directory often


class CloudSync:
    def __init__(self, webapp_url: str, secret: str, timeout: int = 20):
        self.url = webapp_url
        self.secret = secret
        self.timeout = timeout
        self._dir_cache = None
        self._dir_at = 0.0

    def _post(self, payload: dict) -> dict:
        payload = dict(payload, secret=self.secret)
        r = requests.post(self.url, json=payload, timeout=self.timeout,
                          allow_redirects=True)
        r.raise_for_status()
        return r.json()

    def log_session_open(self, station, user, login_iso):
        return self._post({"action": "session_open", "station": station, "user": user, "login_at": login_iso})

    def log_session_close(self, station, user, login_iso, logout_iso, reason):
        return self._post({"action": "session_close", "station": station, "user": user,
                           "login_at": login_iso, "logout_at": logout_iso, "reason": reason})

    def heartbeat(self, station, event, ts_iso):
        return self._post({"action": "heartbeat", "station": station, "event": event, "ts": ts_iso})

    def log_event(self, station, user, app_name, path, decision, ts_iso):
        return self._post({"action": "event", "station": station, "user": user,
                           "app_name": app_name, "path": path, "decision": decision, "ts": ts_iso})

    def upload_screenshot(self, data: bytes, name: str, station="", user="", ts="") -> str:
        # Saved to Drive under a per-user folder; returns the Drive file id.
        res = self._post({"action": "screenshot", "name": name, "station": station,
                          "user": user, "ts": ts,
                          "data_b64": base64.b64encode(data).decode("ascii")})
        return res.get("file_id", "")

    def _directory(self) -> dict:
        now = time.time()
        if self._dir_cache and now - self._dir_at < DIRECTORY_TTL:
            return self._dir_cache
        r = requests.get(self.url, params={"secret": self.secret, "action": "directory"},
                         timeout=self.timeout, allow_redirects=True)
        r.raise_for_status()
        data = r.json()
        if not data.get("ok"):
            raise RuntimeError("directory fetch failed: " + str(data.get("error")))
        self._dir_cache, self._dir_at = data, now
        return data

    def read_users(self) -> list[dict]:
        return self._directory().get("users", [])

    def read_profiles(self) -> dict:
        return self._directory().get("profiles", {})


def from_config(cfg: dict):
    url = (cfg.get("webapp_url") or "").strip()
    secret = (cfg.get("webapp_secret") or "").strip()
    if url and secret:
        return CloudSync(url, secret)
    return None
