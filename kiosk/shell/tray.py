"""Tray icon while the kiosk is open for maintenance (after F8, or from the panel).

It shows that the station is not locked and offers "החזרת הנעילה", which ends
the maintenance at once. Without pystray (or if the tray can't be created) a
small always-on-top button in the corner of the screen does the same.
"""
from __future__ import annotations

import threading
import tkinter as tk

try:  # optional: the installer bundles it
    import pystray
    from PIL import Image, ImageDraw
except Exception:  # pragma: no cover - depends on the machine
    pystray = None

TITLE = "העמדה פתוחה (תחזוקה) — לחצו להחזרת הנעילה"


def _icon_image():
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((10, 28, 54, 60), 6, fill=(230, 120, 20, 255))  # padlock body (orange = open)
    d.arc((18, 6, 46, 42), 180, 330, fill=(230, 120, 20, 255), width=7)  # open shackle
    return img


class MaintenanceTray:
    """Shown in the "hidden" screen; on_relock runs on the Tk thread."""

    def __init__(self, root: tk.Tk, on_relock):
        self.root = root
        self.on_relock = on_relock
        self.icon = None
        self.button: tk.Toplevel | None = None

    def show(self, until_text: str = "") -> None:
        if self.icon or self.button:
            return
        if pystray is not None:
            try:
                menu = pystray.Menu(
                    pystray.MenuItem("החזרת הנעילה", self._clicked, default=True),
                    pystray.MenuItem(f"פתוח לתחזוקה{(' עד ' + until_text) if until_text else ''}", None, enabled=False),
                )
                self.icon = pystray.Icon("kiosk-maintenance", _icon_image(), TITLE, menu)
                threading.Thread(target=self.icon.run, daemon=True).start()
                return
            except Exception:
                self.icon = None
        self._show_button()

    def _clicked(self, *_):
        self.root.after(0, self.on_relock)  # back to the Tk thread

    def _show_button(self) -> None:
        top = tk.Toplevel(self.root, bg="#E67814")
        top.overrideredirect(True)
        top.attributes("-topmost", True)
        tk.Button(top, text="🔒 החזרת הנעילה", command=self.on_relock, bg="#E67814", fg="white",
                  relief="flat", font=("Segoe UI", 11, "bold"), padx=10, pady=4).pack()
        top.update_idletasks()
        x = top.winfo_screenwidth() - top.winfo_width() - 12
        y = top.winfo_screenheight() - top.winfo_height() - 56  # above the taskbar
        top.geometry(f"+{x}+{y}")
        self.button = top

    def hide(self) -> None:
        if self.icon is not None:
            try:
                self.icon.stop()
            except Exception:
                pass
            self.icon = None
        if self.button is not None:
            try:
                self.button.destroy()
            except Exception:
                pass
            self.button = None
