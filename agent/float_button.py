"""A small always-on-top bar shown during a session: the user's name, how long
they've been logged in (updates every second), and a "יציאה" (log out) button.
The bar is draggable — click anywhere on it and drag to move it.

It also auto-logs-out after a configurable idle period (no keyboard/mouse), which
is what closes the session (and fills 'שעת יציאה' in the sheet) when someone just
walks away. Runs in the user session; test on the machine.
"""
from __future__ import annotations
import ctypes
import time
import tkinter as tk


def _idle_seconds() -> float:
    """Seconds since the last keyboard/mouse input (Windows). 0 elsewhere."""
    try:
        class LASTINPUTINFO(ctypes.Structure):
            _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]
        info = LASTINPUTINFO()
        info.cbSize = ctypes.sizeof(info)
        if ctypes.windll.user32.GetLastInputInfo(ctypes.byref(info)):
            millis = ctypes.windll.kernel32.GetTickCount() - info.dwTime
            return millis / 1000.0
    except Exception:
        pass
    return 0.0


class FloatingBar:
    def __init__(self, user_name: str, on_logout, idle_minutes: int = 20):
        self.user_name = user_name
        self.on_logout = on_logout
        self.idle_limit = max(0, idle_minutes) * 60
        self.start = time.monotonic()
        self._drag = (0, 0)
        self._root = None

    def _fmt(self, secs: float) -> str:
        s = int(secs)
        return f"{s // 3600:02d}:{s % 3600 // 60:02d}:{s % 60:02d}"

    def run(self):
        root = tk.Tk()
        self._root = root
        root.overrideredirect(True)        # no title bar / close button
        root.attributes("-topmost", True)
        root.attributes("-alpha", 0.95)
        try:
            root.geometry("+40+40")
        except Exception:
            pass

        bar = tk.Frame(root, bg="#0E2A47", padx=10, pady=6, highlightthickness=1,
                       highlightbackground="#1E88E5")
        bar.pack()

        name = tk.Label(bar, text=self.user_name, fg="#CBD9EA", bg="#0E2A47",
                        font=("Segoe UI", 10, "bold"))
        name.grid(row=0, column=0, padx=(0, 10))

        self.timer = tk.Label(bar, text="00:00:00", fg="white", bg="#0E2A47",
                              font=("Consolas", 13, "bold"))
        self.timer.grid(row=0, column=1, padx=(0, 10))

        btn = tk.Button(bar, text="יציאה", command=self._logout, bg="#C62828",
                        fg="white", relief="flat", font=("Segoe UI", 10, "bold"), padx=10)
        btn.grid(row=0, column=2)

        # drag from anywhere on the bar (except the button)
        for w in (bar, name, self.timer):
            w.bind("<Button-1>", self._start_drag)
            w.bind("<B1-Motion>", self._on_drag)

        self._tick()
        root.mainloop()

    def _start_drag(self, e):
        self._drag = (e.x_root, e.y_root)

    def _on_drag(self, e):
        dx = e.x_root - self._drag[0]
        dy = e.y_root - self._drag[1]
        x = self._root.winfo_x() + dx
        y = self._root.winfo_y() + dy
        self._root.geometry(f"+{x}+{y}")
        self._drag = (e.x_root, e.y_root)

    def _tick(self):
        self.timer.config(text=self._fmt(time.monotonic() - self.start))
        if self.idle_limit and _idle_seconds() >= self.idle_limit:
            self._logout(reason="idle")
            return
        self._root.after(1000, self._tick)

    def _logout(self, reason="logout"):
        try:
            self.on_logout(reason)
        finally:
            if self._root:
                self._root.destroy()
                self._root = None
