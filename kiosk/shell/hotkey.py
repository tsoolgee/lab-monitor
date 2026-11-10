"""Global F8 hotkey (works while other programs have the focus).

RegisterHotKey on a dedicated thread with its own message loop. If F8 is
already taken by another program the Shell still catches F8 in its own window.
"""
from __future__ import annotations

import sys
import threading
from typing import Callable

VK_F8 = 0x77
WM_HOTKEY = 0x0312
MOD_NOREPEAT = 0x4000


class F8Hotkey(threading.Thread):
    def __init__(self, on_press: Callable[[], None]):
        super().__init__(daemon=True)
        self.on_press = on_press
        self.registered = False

    def run(self) -> None:
        if sys.platform != "win32":
            return
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        self.registered = bool(user32.RegisterHotKey(None, 1, MOD_NOREPEAT, VK_F8))
        if not self.registered:
            return
        msg = wintypes.MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            if msg.message == WM_HOTKEY and msg.wParam == 1:
                self.on_press()
