"""App-control decision engine (Python).

Pinned by the shared vectors in kiosk/core/spec/match-vectors.json
(see tests/test_matcher.py). This is the one place a bug
becomes a security hole, so it is kept tiny and fully tested.

Decision order (default-deny allow-list):
  1. always_block (by file name)   -> blocked, overrides everything
  2. a profile allow entry matches  -> allowed
  3. enforce_block is False          -> allowed (audit-only); event still reported
  4. otherwise                       -> blocked
"""
from __future__ import annotations
from dataclasses import dataclass, field

# Shells / admin tools: blocked for everyone, whatever the profile says.
DEFAULT_ALWAYS_BLOCK = [
    "cmd.exe", "powershell.exe", "pwsh.exe", "powershell_ise.exe",
    "taskmgr.exe", "regedit.exe", "reg.exe", "mmc.exe",
    "cscript.exe", "wscript.exe", "control.exe", "gpedit.msc",
    # LOLBins added for spec v2, SEC-A3
    "mshta.exe", "regsvr32.exe", "rundll32.exe", "msiexec.exe", "certutil.exe",
    "bitsadmin.exe", "wmic.exe", "msconfig.exe", "schtasks.exe", "at.exe",
    "sc.exe", "net.exe", "net1.exe", "ftp.exe", "telnet.exe", "bash.exe", "wsl.exe",
]

# User-writable locations: anything running from here is blocked, overriding
# allow rules (stops portable / no-install EXEs).
DEFAULT_BLOCKED_PREFIXES = [
    "c:\\users\\",
    "c:\\windows\\temp\\",
    "c:\\programdata\\",
    # inside Windows, writable (and runnable) by a standard user
    "c:\\windows\\tasks\\",
    "c:\\windows\\tracing\\",
    "c:\\windows\\debug\\",
    "c:\\windows\\registration\\crmlog\\",
    "c:\\windows\\system32\\tasks\\",
    "c:\\windows\\system32\\tasks_migrated\\",
    "c:\\windows\\system32\\spool\\drivers\\color\\",
    "c:\\windows\\system32\\spool\\printers\\",
    "c:\\windows\\system32\\spool\\servers\\",
    "c:\\windows\\system32\\com\\dmp\\",
    "c:\\windows\\system32\\fxstmp\\",
    "c:\\windows\\system32\\microsoft\\crypto\\rsa\\machinekeys\\",
    "c:\\windows\\syswow64\\tasks\\",
    "c:\\windows\\syswow64\\com\\dmp\\",
    "c:\\windows\\syswow64\\fxstmp\\",
    "c:\\$recycle.bin\\",
]


@dataclass
class AppRule:
    kind: str          # "path" | "hash" | "signature"
    value: str
    app_name: str = ""
    sha256: str = ""   # path rules only: the file must ALSO have this hash


@dataclass
class AppProfile:
    enforce_block: bool = True
    apps: list[AppRule] = field(default_factory=list)


@dataclass
class ProcInfo:
    path: str = ""
    file_name: str = ""
    publisher: str | None = None
    sig_valid: bool = False
    sha256: str | None = None


def normalize_path(p: str | None) -> str:
    s = (p or "").replace("/", "\\")
    while "\\\\" in s:
        s = s.replace("\\\\", "\\")
    return s.strip().lower()


def _eq_ci(a: str | None, b: str | None) -> bool:
    return (a or "").strip().lower() == (b or "").strip().lower()


def decide(proc: ProcInfo, profile: AppProfile, always_block=None, blocked_prefixes=None):
    """Return (decision, reason) where decision is 'allowed' or 'blocked'."""
    block = always_block if always_block is not None else DEFAULT_ALWAYS_BLOCK
    prefixes = blocked_prefixes if blocked_prefixes is not None else DEFAULT_BLOCKED_PREFIXES
    fn = (proc.file_name or "").lower()
    if fn in [b.lower() for b in block]:
        return ("blocked", "always_block")

    np = normalize_path(proc.path)
    # approved by content (hash): exactly the approved program, in any folder
    if proc.sha256:
        for e in profile.apps:
            if e.kind == "hash" and _eq_ci(proc.sha256, e.value):
                return ("allowed", "hash")
            if e.kind == "path" and e.sha256 and _eq_ci(proc.sha256, e.sha256):
                nv = normalize_path(e.value)
                if (nv.endswith("\\") and np.startswith(nv)) or np == nv:
                    return ("allowed", "path_pinned")
    for pref in prefixes:
        if np.startswith(normalize_path(pref)):
            return ("blocked", "blocked_location")

    for e in profile.apps:
        if e.kind == "path":
            nv = normalize_path(e.value)
            is_folder = nv.endswith("\\")
            hit = np.startswith(nv) if is_folder else np == nv
            if hit and e.sha256 and not (proc.sha256 and _eq_ci(proc.sha256, e.sha256)):
                hit = False  # right path, wrong (or unknown) content
            if hit:
                return ("allowed", "path")
        elif e.kind == "hash":
            if proc.sha256 and _eq_ci(proc.sha256, e.value):
                return ("allowed", "hash")
        elif e.kind == "signature":
            if proc.sig_valid and proc.publisher and _eq_ci(proc.publisher, e.value):
                return ("allowed", "signature")

    if not profile.enforce_block:
        return ("allowed", "audit_only")
    return ("blocked", "default_deny")
