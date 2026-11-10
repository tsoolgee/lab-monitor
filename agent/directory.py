"""Users + profiles come from the Google Sheet (admin-editable) and are cached
locally so a network/Google outage never locks the room out. Login validation
compares the password from the Users tab in constant time.

Passwords are plaintext in the Sheet by the admin's choice (see SHEETS.md). The
local cache is written to the SYSTEM/Admins-only data dir.
"""
from __future__ import annotations
import hmac
import json
import os

from matcher import AppProfile, AppRule


def _norm_id(s: str) -> str:
    d = "".join(ch for ch in (s or "") if ch.isdigit())
    return d.zfill(9) if 0 < len(d) <= 9 else ""


class Directory:
    def __init__(self, cache_path: str, base_profile: dict):
        self.cache_path = cache_path
        self.base_profile = base_profile
        self.users = {}       # national_id -> {id, name, pw, profile, ...}
        self.profiles = {}    # profile name -> {enforce_block, apps}
        self._load_cache()

    def refresh_from_sheet(self, sync) -> bool:
        """Pull the Users + Profiles tabs; on success update the local cache."""
        try:
            users = {_norm_id(u["id"]): u for u in sync.read_users() if _norm_id(u["id"])}
            profiles = sync.read_profiles()
        except Exception:
            return False
        self.users, self.profiles = users, profiles
        self._save_cache()
        return True

    def _load_cache(self):
        try:
            d = json.load(open(self.cache_path, encoding="utf-8"))
            self.users = d.get("users", {})
            self.profiles = d.get("profiles", {})
        except FileNotFoundError:
            return

    def _save_cache(self):
        os.makedirs(os.path.dirname(self.cache_path), exist_ok=True)
        tmp = self.cache_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"users": self.users, "profiles": self.profiles}, f, ensure_ascii=False)
        os.replace(tmp, self.cache_path)

    def validate(self, national_id: str, password: str):
        u = self.users.get(_norm_id(national_id))
        stored = str(u["pw"]) if u else ""
        # empty password on either side never logs in
        if stored == "" or password == "":
            # keep the timing similar to a real comparison
            hmac.compare_digest("\x00", "\x01")
            return None
        ok = hmac.compare_digest(str(password), stored)
        return u if u and ok else None

    def profile_for(self, user: dict) -> AppProfile:
        name = (user or {}).get("profile") or "בסיס"
        prof = self.profiles.get(name) or self.base_profile
        return AppProfile(
            enforce_block=bool(prof.get("enforce_block", True)),
            apps=[AppRule(a.get("kind", "path"), a.get("value", ""), a.get("app_name", ""))
                  for a in prof.get("apps", [])],
        )
