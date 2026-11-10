"""Full-screen login gate. Until a valid ת.ז. + password is entered, the desktop
is covered and the taskbar/close paths are suppressed. On success it hands back
the identified user; the agent then unlocks and starts monitoring.

The actual "cannot be bypassed" strength comes from running as the shell / kiosk
plus the protected SYSTEM service (see install.ps1) — this window is the visible
gate, not the whole defence. Needs to be tested on the machine (tkinter present).
"""
from __future__ import annotations
import tkinter as tk


class LoginGate:
    def __init__(self, validate, station_id: str):
        # validate(national_id, password) -> user dict or None
        self.validate = validate
        self.station_id = station_id
        self.user = None

    def run(self):
        root = tk.Tk()
        root.title("כניסה")
        root.attributes("-fullscreen", True)
        root.attributes("-topmost", True)
        root.configure(bg="#0E2A47")
        root.protocol("WM_DELETE_WINDOW", lambda: None)   # no closing the gate
        # swallow the usual "get me out of here" keys
        for seq in ("<Alt-F4>", "<Escape>", "<Control-w>"):
            root.bind_all(seq, lambda e: "break")

        wrap = tk.Frame(root, bg="#0E2A47")
        wrap.place(relx=0.5, rely=0.45, anchor="center")

        tk.Label(wrap, text="חדר מחשבים — כניסה", font=("Segoe UI", 26, "bold"),
                 fg="white", bg="#0E2A47").pack(pady=(0, 6))
        tk.Label(wrap, text=f"עמדה {self.station_id}", font=("Segoe UI", 13),
                 fg="#9DB8D6", bg="#0E2A47").pack(pady=(0, 24))

        tk.Label(wrap, text="תעודת זהות", fg="#CBD9EA", bg="#0E2A47").pack(anchor="e")
        e_id = tk.Entry(wrap, font=("Segoe UI", 16), justify="center", width=22)
        e_id.pack(pady=(0, 12)); e_id.focus_set()

        tk.Label(wrap, text="סיסמה", fg="#CBD9EA", bg="#0E2A47").pack(anchor="e")
        e_pw = tk.Entry(wrap, font=("Segoe UI", 16), justify="center", width=22, show="●")
        e_pw.pack(pady=(0, 12))

        msg = tk.Label(wrap, text="", fg="#FF9B9B", bg="#0E2A47", font=("Segoe UI", 12))
        msg.pack(pady=(2, 10))

        def submit(*_):
            u = self.validate(e_id.get().strip(), e_pw.get())
            if u:
                self.user = u
                root.destroy()
            else:
                msg.config(text="בדיקת הפרטים נכשלה")
                e_pw.delete(0, "end")

        e_pw.bind("<Return>", submit)
        tk.Button(wrap, text="כניסה", font=("Segoe UI", 15, "bold"), width=16,
                  command=submit, bg="#1E88E5", fg="white", relief="flat").pack(pady=6)

        root.mainloop()
        return self.user
