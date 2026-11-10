"""Agent configuration and the base permission profile.

The admin controls per-user permissions centrally (see SHEETS.md). This file
holds only station-local settings and the built-in BASE profile that applies
until a per-user profile is loaded. Base = Word + the apps named in the spec.
Sensitive values (Google credentials) come from a protected file, never hard-coded.
"""
from __future__ import annotations
import json
import os

# Data dir is SYSTEM/Admins only (install.ps1 sets the ACL).
DATA_DIR = os.environ.get("LABAGENT_DATA", r"C:\ProgramData\LabMonitor")
CONFIG_PATH = os.path.join(DATA_DIR, "config.json")
QUEUE_DIR = os.path.join(DATA_DIR, "queue")

# Station-local settings. config.json in DATA_DIR overrides any of these, e.g.
#   { "station_id": "PC-02", "capture_interval_seconds": 20 }
DEFAULTS = {
    "station_id": "PC-01",
    "capture_interval_seconds": 10,
    "image_quality": 60,
    "heartbeat_seconds": 60,
    "idle_logout_minutes": 20,
    "enforce_block": True,
    "webapp_url": "https://script.google.com/macros/s/AKfycbzUbOLiPCbqwe-1wkCxgYb7hhakijV1ioCbNvfM3RUYKtex54hgSqaAHptk8wWeSXKvpQ/exec",
    "webapp_secret": "vGJWwdseXw-PjO87FDjUxXuAARtkfSfU",
}

# Base profile ("בסיס"): applies to any user whose profile is missing in the
# Sheet. Folder rules end with a backslash = everything under that folder.
# (A raw string cannot end with a backslash, so the separator is appended.)
SEP = "\\"
BASE_PROFILE = {
    "enforce_block": True,
    "apps": [
        {"app_name": "Microsoft Word", "kind": "path", "value": r"C:\Program Files\Microsoft Office" + SEP},
        {"app_name": "קורא PDF", "kind": "path", "value": r"C:\Program Files\Adobe\Acrobat DC" + SEP},
        {"app_name": "תורת אמת", "kind": "path", "value": r"C:\Program Files\ToratEmet" + SEP},
        {"app_name": "אוצריא", "kind": "path", "value": r"C:\Program Files\Otzaria" + SEP},
    ],
}


def load() -> dict:
    cfg = dict(DEFAULTS)
    try:
        with open(CONFIG_PATH, encoding="utf-8") as f:
            cfg.update(json.load(f))
    except FileNotFoundError:
        pass
    return cfg


def ensure_dirs() -> None:
    os.makedirs(QUEUE_DIR, exist_ok=True)
