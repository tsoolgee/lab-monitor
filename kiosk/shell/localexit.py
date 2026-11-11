"""F8 exit when the station service is down.

The service keeps the exit passwords' argon2id hashes (never the passwords) in
%ProgramData%\\TSOOL GEE\\Kiosk Exit\\exit-cache.json, readable by the kiosk
screen. When the service can't be reached, the screen checks the password
against that copy itself, so the computer can always be opened with F8.
"""
from __future__ import annotations

import base64
import hmac
import json
import os


def cache_path() -> str:
    pd = os.environ.get("ProgramData") or r"C:\ProgramData"
    return os.path.join(pd, "TSOOL GEE", "Kiosk Exit", "exit-cache.json")


def load_hashes(path: str | None = None) -> list[str]:
    try:
        with open(path or cache_path(), encoding="utf-8") as f:
            return [h for h in json.load(f).get("hashes", []) if isinstance(h, str)]
    except (OSError, ValueError, AttributeError):
        return []


def _b64(s: str) -> bytes:
    return base64.b64decode(s + "=" * (-len(s) % 4))


def verify(password: str, phc: str) -> bool:
    """argon2id PHC string as the service writes it: $argon2id$v=19$m=..,t=..,p=..$salt$hash"""
    try:
        from argon2.low_level import Type, hash_secret_raw
        parts = phc.split("$")
        if len(parts) != 6 or parts[1] != "argon2id" or parts[2] != "v=19":
            return False
        params = dict(kv.split("=", 1) for kv in parts[3].split(","))
        salt, want = _b64(parts[4]), _b64(parts[5])
        got = hash_secret_raw(password.encode("utf-8"), salt, time_cost=int(params["t"]), memory_cost=int(params["m"]),
                              parallelism=int(params["p"]), hash_len=len(want), type=Type.ID)
        return hmac.compare_digest(got, want)
    except Exception:
        return False


def check(password: str, path: str | None = None) -> str:
    """"ok", "bad" (wrong password) or "disabled" (no exit password / no copy yet)."""
    hashes = load_hashes(path)
    if not hashes:
        return "disabled"
    return "ok" if any(verify(password, h) for h in hashes) else "bad"
