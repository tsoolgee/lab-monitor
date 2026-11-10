"""Process monitor + enforcement. Watches for newly launched processes, asks the
decision engine, and — when enforce_block is on — terminates anything not allowed,
reporting the event either way.

MVP matching uses path / hash / file-name (the secure, recommended path). Publisher
(Authenticode) verification is a documented upgrade: it needs WinVerifyTrust via
ctypes and must be tested on the machine; until then signature rules simply do not
match (fail-closed), which is safe. Needs `psutil` on the target machine.
"""
from __future__ import annotations
import hashlib
import os
import time

from matcher import decide, ProcInfo, AppProfile


def _sha256(path: str) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def proc_info(path: str) -> ProcInfo:
    return ProcInfo(
        path=path or "",
        file_name=os.path.basename(path or ""),
        publisher=None,      # Authenticode not wired yet -> signature rules fail closed
        sig_valid=False,
        sha256=None,
    )


def needs_hash(profile: AppProfile) -> bool:
    return any(a.kind == "hash" for a in profile.apps)


def watch(profile: AppProfile, on_event, should_stop, always_block=None, poll_seconds: float = 1.0):
    """Poll for new PIDs and evaluate each once. `on_event(info, decision, reason)`
    is called for every user-launched process; the caller logs + (optionally) the
    process is terminated here when blocked."""
    import psutil

    # (pid, create_time) identifies a process even if the PID is reused.
    def key(p):
        return (p.info["pid"], p.info.get("create_time"))

    seen = set(key(p) for p in psutil.process_iter(["pid", "create_time"]))
    want_hash = needs_hash(profile)
    while not should_stop():
        for p in psutil.process_iter(["pid", "exe", "name", "create_time"]):
            k = key(p)
            if k in seen:
                continue
            seen.add(k)
            exe = p.info.get("exe") or ""
            if not exe:
                continue        # system / access-denied process
            info = proc_info(exe)
            if want_hash:
                info.sha256 = _sha256(exe)
            decision, reason = decide(info, profile, always_block)
            if decision == "blocked" and profile.enforce_block:
                try:
                    psutil.Process(p.info["pid"]).kill()
                except Exception:
                    pass
            on_event(info, decision, reason)
        time.sleep(poll_seconds)
