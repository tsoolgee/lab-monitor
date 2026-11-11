"""No Start menu while the station is locked (no user logged in).

The Windows desktop runs behind the kiosk screen even before anyone logs in,
so the Start button and the Windows key could open the Start menu over the
lock screen. While `active`:
  - a low-level keyboard hook swallows the Windows keys and Ctrl+Esc;
  - the taskbar (with the Start button) is hidden.
In a session (the bar), and outside the kiosk, both are back to normal.
"""
from __future__ import annotations

import sys
import threading

VK_LWIN, VK_RWIN, VK_ESCAPE, VK_CONTROL = 0x5B, 0x5C, 0x1B, 0x11
WH_KEYBOARD_LL = 13


def should_block(vk: int, ctrl_down: bool) -> bool:
    """The keys that open the Start menu."""
    return vk in (VK_LWIN, VK_RWIN) or (vk == VK_ESCAPE and ctrl_down)


class StartBlock(threading.Thread):
    def __init__(self) -> None:
        super().__init__(daemon=True)
        self.active = False
        self._u = None

    def run(self) -> None:
        if sys.platform != "win32":
            return
        import ctypes
        from ctypes import wintypes

        u = ctypes.WinDLL("user32", use_last_error=True)
        self._u = u
        LRESULT = ctypes.c_ssize_t
        proto = ctypes.WINFUNCTYPE(LRESULT, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)
        u.CallNextHookEx.argtypes = [wintypes.HHOOK, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM]
        u.CallNextHookEx.restype = LRESULT
        u.SetWindowsHookExW.argtypes = [ctypes.c_int, proto, wintypes.HINSTANCE, wintypes.DWORD]
        u.SetWindowsHookExW.restype = wintypes.HHOOK
        u.GetAsyncKeyState.restype = ctypes.c_short

        def hook(code, wparam, lparam):
            if code == 0 and self.active:
                vk = ctypes.cast(lparam, ctypes.POINTER(wintypes.DWORD))[0]  # KBDLLHOOKSTRUCT.vkCode
                if should_block(vk, bool(u.GetAsyncKeyState(VK_CONTROL) & 0x8000)):
                    return 1
            return u.CallNextHookEx(None, code, wparam, lparam)

        self._proc = proto(hook)  # kept alive
        if not u.SetWindowsHookExW(WH_KEYBOARD_LL, self._proc, None, 0):
            return
        msg = wintypes.MSG()
        while u.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            pass

    def set(self, on: bool) -> None:
        """Block (locked / login screen) or allow (session, maintenance)."""
        self.active = on
        if sys.platform != "win32":
            return
        try:
            import ctypes
            u = self._u or ctypes.windll.user32
            for cls in ("Shell_TrayWnd", "Shell_SecondaryTrayWnd"):
                h = u.FindWindowW(cls, None)
                if h:
                    u.ShowWindow(h, 0 if on else 5)  # SW_HIDE / SW_SHOW
        except Exception:
            pass
