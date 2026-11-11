"""Tray icon while the kiosk is open for maintenance (after F8, or from the panel).

Its menu: bring the lock back, the local admin tool, the admin panel (on the
local network and from outside), and restarting the kiosk screen or the whole
station software. Without pystray (or if the tray can't be created) a small
always-on-top panel in the corner of the screen offers the same.
"""
from __future__ import annotations

import threading
import tkinter as tk

try:  # optional: the installer bundles it
    import pystray
    from PIL import Image, ImageDraw
except Exception:  # pragma: no cover - depends on the machine
    pystray = None

TITLE = "העמדה פתוחה (תחזוקה)"


def _icon_image():
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((10, 28, 54, 60), 6, fill=(230, 120, 20, 255))  # padlock body (orange = open)
    d.arc((18, 6, 46, 42), 180, 330, fill=(230, 120, 20, 255), width=7)  # open shackle
    return img


def menu_items(state: dict | None) -> list[tuple[str, str]]:
    """(label, action) for the menu; "-" = separator. Actions are handled by the Shell."""
    st = state or {}
    items = [("החזרת הנעילה", "relock"), ("חלון הקיוסק", "show_window"), ("-", ""), ("ניהול מקומי של העמדה", "local_admin"),
             ("הגדרות סייר הקבצים (מקומי)", "explorer_settings")]
    if st.get("panel_local"):
        items.append(("לוח הניהול — ברשת המקומית", "panel_local"))
    if st.get("panel_public"):
        items.append(("לוח הניהול — מבחוץ", "panel_public"))
    items += [("-", ""), ("הפעלה מחדש של מסך הקיוסק", "restart_shell"),
              ("הפעלה מחדש של כל התוכנה (כולל השירות)", "restart_all")]
    return items


class MaintenanceTray:
    """Shown in the "hidden" screen. on_action(name) runs on the Tk thread."""

    def __init__(self, root: tk.Tk, on_action):
        self.root = root
        self.on_action = on_action
        self.icon = None
        self.panel: tk.Toplevel | None = None

    def show(self, state: dict | None = None) -> None:
        if self.icon or self.panel:
            return
        items = menu_items(state)
        self.items = items
        self._show_panel(items)  # a window that can be moved (and closed to the tray icon)
        if pystray is not None:
            try:
                entries = []
                for label, act in items:
                    if label == "-":
                        entries.append(pystray.Menu.SEPARATOR)
                    else:
                        entries.append(pystray.MenuItem(label, self._cb(act), default=(act == "relock")))
                self.icon = pystray.Icon("kiosk-maintenance", _icon_image(), TITLE, pystray.Menu(*entries))
                threading.Thread(target=self.icon.run, daemon=True).start()
            except Exception:
                self.icon = None

    def _cb(self, act: str):
        return lambda *_: self.root.after(0, lambda: self.on_action(act))  # back to the Tk thread

    def _show_panel(self, items) -> None:
        """The kiosk as a normal window while it is open: moved by its title bar,
        closed to the tray icon (and opened again from it)."""
        top = tk.Toplevel(self.root, bg="#E67814")
        top.title("הקיוסק פתוח — תחזוקה")
        top.resizable(False, False)
        top.attributes("-topmost", True)
        top.protocol("WM_DELETE_WINDOW", top.withdraw if pystray is not None else (lambda: None))
        tk.Label(top, text="🔓 " + TITLE, bg="#E67814", fg="white", font=("Segoe UI", 11, "bold")).pack(fill="x", padx=8, pady=(6, 2))
        for label, act in items:
            if label == "-" or act == "show_window":
                continue
            tk.Button(top, text=label, command=lambda a=act: self.on_action(a), relief="flat", anchor="e",
                      font=("Segoe UI", 10)).pack(fill="x", padx=6, pady=1)
        top.update_idletasks()
        x = top.winfo_screenwidth() - top.winfo_width() - 12
        y = top.winfo_screenheight() - top.winfo_height() - 80  # above the taskbar
        top.geometry(f"+{x}+{y}")
        self.panel = top

    def show_window(self) -> None:
        """Bring the maintenance window back (tray menu)."""
        if self.panel is not None:
            try:
                self.panel.deiconify()
                self.panel.lift()
                return
            except Exception:
                self.panel = None
        self._show_panel(getattr(self, "items", menu_items(None)))

    def hide(self) -> None:
        if self.icon is not None:
            try:
                self.icon.stop()
            except Exception:
                pass
            self.icon = None
        if self.panel is not None:
            try:
                self.panel.destroy()
            except Exception:
                pass
            self.panel = None
