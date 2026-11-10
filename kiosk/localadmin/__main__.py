"""kiosk-local-admin: status + change the exit password (run as administrator)."""
from __future__ import annotations

import getpass
import tkinter as tk

from kiosk.shell.client import PipeClient, ServiceError
from . import logic

FONT = "Segoe UI"


def main() -> None:
    client = PipeClient()
    root = tk.Tk()
    root.title("ניהול עמדה")
    root.geometry("440x430")
    root.resizable(False, False)
    status = tk.Label(root, justify="right", font=(FONT, 11), anchor="e")
    status.pack(fill="x", padx=16, pady=(14, 8))

    def refresh() -> None:
        try:
            st = client.call("snapshot")["state"]
        except ServiceError:
            st = None
        status.config(text="\n".join(logic.status_lines(st)))
    refresh()

    frm = tk.LabelFrame(root, text="החלפת סיסמת יציאה (F8)", font=(FONT, 11), padx=12, pady=8, labelanchor="ne")
    frm.pack(fill="x", padx=16)
    entries = {}
    for key, label in (("old", "סיסמה נוכחית"), ("new", "סיסמה חדשה"), ("again", "שוב סיסמה חדשה")):
        tk.Label(frm, text=label, font=(FONT, 10)).pack(anchor="e")
        e = tk.Entry(frm, show="●", font=(FONT, 12), justify="center")
        e.pack(fill="x", pady=(0, 6))
        entries[key] = e
    msg = tk.Label(frm, text="", font=(FONT, 10), wraplength=380)
    msg.pack(pady=4)

    def submit() -> None:
        old, new, again = (entries[k].get() for k in ("old", "new", "again"))
        err = logic.change_exit_password(client, old, new, again, by=getpass.getuser())
        for e in entries.values():
            e.delete(0, "end")
        if err:
            msg.config(text=logic.error_text(err), fg="#c62828")
        else:
            msg.config(text="הסיסמה הוחלפה ותישלח לשרת", fg="#1b8a4b")
            refresh()
    tk.Button(frm, text="שמירה", font=(FONT, 11, "bold"), command=submit, width=12).pack(pady=(4, 2))
    tk.Button(root, text="רענון מצב", command=refresh).pack(pady=10)
    root.mainloop()


if __name__ == "__main__":
    main()
