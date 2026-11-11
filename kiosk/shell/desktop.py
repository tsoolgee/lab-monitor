"""The Windows desktop inside a kiosk session.

The kiosk user's logon shell is kiosk-shell.exe, so Windows never starts
explorer for them. When a user is inside a session (the "bar" screen) the Shell
starts explorer.exe as the desktop (wallpaper, icons, taskbar), and keeps closing
File Explorer windows: explorer is allowed so the desktop works, browsing the
disk is not. Open/Save dialogs inside programs (Word) are not affected.

explorer becomes the desktop only when no desktop is running yet and the
machine shell (HKLM Winlogon\\Shell) is explorer.exe. If it opens as a folder
window instead, that window is closed and we stop trying (no flashing loop).
"""
from __future__ import annotations

import os
import subprocess
import sys
import time

# window classes of File Explorer folder windows (Windows 10/11)
FOLDER_CLASSES = frozenset({"CabinetWClass", "ExploreWClass"})
EXPLORER = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "explorer.exe")
RETRY_SEC = 10
MAX_TRIES = 3


def should_close(window_class: str) -> bool:
    return window_class in FOLDER_CLASSES


class Desktop:
    def __init__(self, enabled: bool | None = None, launch=None, now=time.monotonic):
        self.enabled = (sys.platform == "win32") if enabled is None else enabled
        self._launch = launch or (lambda: subprocess.Popen([EXPLORER], close_fds=True))
        self._now = now
        self.tries = 0
        self.last_try = -1e9
        self.closed = 0
        if self.enabled:
            import ctypes
            from ctypes import wintypes
            self._u = ctypes.WinDLL("user32", use_last_error=True)
            self._u.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
            self._u.FindWindowW.restype = wintypes.HWND
            self._u.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
            self._u.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
            self._enum_proto = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
            self._ctypes = ctypes

    # ---------- the desktop ----------
    def running(self) -> bool:
        """True when a desktop (taskbar) exists in this session."""
        if not self.enabled:
            return True
        return bool(self._u.FindWindowW("Shell_TrayWnd", None))

    def ensure(self) -> bool:
        """Start explorer as the desktop if it isn't running. Returns True when a start was attempted."""
        if not self.enabled or self.running():
            return False
        now = self._now()
        if self.tries >= MAX_TRIES or now - self.last_try < RETRY_SEC:
            return False
        self.tries += 1
        self.last_try = now
        try:
            self._launch()
        except OSError:
            pass
        return True

    def reset(self) -> None:
        """A new session: allow new attempts."""
        self.tries = 0
        self.last_try = -1e9

    # ---------- no File Explorer ----------
    def close_folders(self) -> int:
        """Ask every File Explorer window on this desktop to close. Returns how many."""
        if not self.enabled:
            return 0
        found = []
        buf = self._ctypes.create_unicode_buffer(64)

        def cb(hwnd, _):
            self._u.GetClassNameW(hwnd, buf, 64)
            if should_close(buf.value):
                found.append(hwnd)
            return True

        self._u.EnumWindows(self._enum_proto(cb), 0)
        for hwnd in found:
            self._u.PostMessageW(hwnd, 0x0010, 0, 0)  # WM_CLOSE
        self.closed += len(found)
        return len(found)
