"""KioskShell — the user-facing screen that replaces explorer (task T-13).

Screens (chosen from the service snapshot, see texts.screen_for):
  login    full screen: station ID, ת.ז. + password
  lobby    full screen personal area: balances, quotas, history, "enter" / "exit"
  bar      a small always-on-top bar: time left, programs, logout
  locked   full screen: locked by the administrator (+ message)
  hidden   nothing (maintenance / after the F8 exit)
  unavailable  the service can't be reached

F8 — always, in every screen and inside programs — opens the exit-password
prompt. There is no exit button anywhere. The password is checked by the
service, never here.
"""
from __future__ import annotations

import os
import queue
import threading
import time
import tkinter as tk
from tkinter import ttk

from . import texts
from .client import PipeClient, ServiceError, Watcher
from .desktop import Desktop
from .tray import MaintenanceTray
from .hotkey import F8Hotkey
from .startblock import StartBlock
from . import localexit
from . import shelllog
from .shelllog import log

# development only: never cover the screen (KIOSK_SHELL_WINDOWED=1)
WINDOWED = os.environ.get("KIOSK_SHELL_WINDOWED") == "1"

BG = "#0E2A47"
FG = "white"
SUB = "#9DB8D6"
ERR = "#FF9B9B"
FONT = "Segoe UI"
BAR_W = 540


class Shell:
    def __init__(self, client: PipeClient | None = None, watch_client: PipeClient | None = None):
        self.client = client or PipeClient()
        if not WINDOWED:
            shelllog.setup(PipeClient)  # shell.log on the station (the panel's "logs")
        log.info("kiosk screen started")
        self.watch_client = watch_client or PipeClient()
        self.events: queue.Queue = queue.Queue()
        self.state: dict | None = None
        self.screen = ""
        self.warned: set[int] = set()
        self.last_message: tuple | None = None
        self.exit_dialog: tk.Toplevel | None = None
        self.chat_top: tk.Toplevel | None = None
        self.bar_x: int | None = None  # the bar's place (dragged by the user, kept by the service for the next user)
        self.bar_y = 0
        self.local_open = False  # opened with F8 while the service was down (checked here)
        self._drag_dx = self._drag_dy = 0
        self._dragged = False
        # no Start menu over the lock / login screen (not in the windowed dev mode)
        self.startblock = StartBlock()
        if not WINDOWED:
            self.startblock.start()
        # the Windows desktop in a session, without File Explorer (not in the windowed dev mode)
        self.desktop = Desktop(enabled=False) if WINDOWED else Desktop()

        self.root = tk.Tk()
        self.root.title("עמדה")
        self.root.configure(bg=BG)
        self.root.protocol("WM_DELETE_WINDOW", lambda: None)
        for seq in ("<Alt-F4>", "<Escape>", "<Control-w>"):
            self.root.bind_all(seq, lambda e: "break")
        self.root.bind_all("<F8>", lambda e: self.ask_exit())
        self.body = tk.Frame(self.root, bg=BG)
        self.body.pack(fill="both", expand=True)
        self.tray = MaintenanceTray(self.root, self.tray_action)

    # ---------- plumbing ----------
    def run(self) -> None:
        Watcher(self.watch_client, lambda s: self.events.put(("state", s))).start()
        F8Hotkey(lambda: self.events.put(("f8", None))).start()
        self.root.after(100, self._pump)
        self.root.after(1000, self._tick)
        self.root.mainloop()

    def _pump(self) -> None:
        try:
            while True:
                try:
                    kind, data = self.events.get_nowait()
                except queue.Empty:
                    break
                try:
                    if kind == "state":
                        self.apply(data)
                    elif kind == "f8":
                        self.ask_exit()
                    elif kind == "call":
                        data()
                except Exception:  # one failing handler must never freeze the kiosk screen
                    log.exception("event %s failed", kind)
        finally:
            self.root.after(100, self._pump)

    def background(self, fn, done) -> None:
        """Run a blocking service call off the UI thread; done(result, error_code) on the UI thread."""
        def work():
            try:
                r, err = fn(), None
            except ServiceError as e:
                r, err = None, e
            # callbacks get the error code, unless they asked for the whole error (login: detail)
            if err is not None and not getattr(done, "wants_detail", False):
                code = err.code
                self.events.put(("call", lambda: done(r, code)))
            else:
                self.events.put(("call", lambda: done(r, err)))
        threading.Thread(target=work, daemon=True).start()

    def clear(self) -> None:
        for w in self.body.winfo_children():
            w.destroy()

    def fullscreen(self, on: bool) -> None:
        self.root.deiconify()
        if WINDOWED:
            self.root.geometry("900x600+40+40" if on else "520x46+40+40")
            return
        self.root.attributes("-topmost", True)
        if on:
            self.root.overrideredirect(False)
            self.root.attributes("-fullscreen", True)
        else:
            self.root.attributes("-fullscreen", False)
            self.root.overrideredirect(True)
            w = BAR_W
            sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
            mode = self.bar_mode()
            pos = (self.state or {}).get("bar_pos")
            if self.bar_x is None and pos:  # a new Shell (next user): where the last one left it
                self.bar_x, self.bar_y = pos.get("x", 0), pos.get("y", 0)
            if mode == "fixed" or self.bar_x is None:
                self.bar_x, self.bar_y = (sw - w) // 2, 0
            if mode != "free":
                self.bar_y = 0
            self.bar_x = max(0, min(sw - w, self.bar_x))
            self.bar_y = max(0, min(sh - 46, self.bar_y))
            self.root.geometry(f"{w}x46+{self.bar_x}+{self.bar_y}")

    def bar_mode(self) -> str:
        """free (anywhere) | top (along the top edge) | fixed — set in the panel."""
        m = (self.state or {}).get("bar_mode") or "free"
        return m if m in ("free", "top", "fixed") else "free"

    # ---------- state ----------
    def apply(self, state: dict | None) -> None:
        self.state = state
        if state and state.get("message") and (state.get("message_id"), state["message"]) != self.last_message:
            self.last_message = (state.get("message_id"), state["message"])
            if state.get("message_local"):
                self.popup(state["message"])  # from the station itself (printing): no reply box
            else:
                self.chat_message(state["message"])
        locked_in = (state or {}).get("input_locked_until") or 0
        if locked_in and locked_in != getattr(self, "input_lock_shown", 0):
            self.popup(texts.input_lock_text(locked_in, bool((state or {}).get("input_locked_remote"))))  # closes by itself
        self.input_lock_shown = locked_in
        self.cursor_label((state or {}).get("remote_label") or "")
        remote = bool(state and state.get("remote_active"))
        if remote and not getattr(self, "remote_shown", False):
            self.popup("האחראי מתחבר למסך הזה" + (" ושולט בו" if state.get("remote_level") == "control" else ""))
        self.remote_shown = remote
        screen = texts.screen_for(state)
        if screen == "updating":
            self.updating_since = getattr(self, "updating_since", 0) or time.time()
            self.updating_station = (state or {}).get("station_id", "")
        elif state is None and time.time() - (getattr(self, "updating_since", 0) or 0) < 30 * 60:
            screen = "updating"  # the service restarts into the new version: still updating
        elif state is not None:
            self.updating_since = 0
        if state is not None:
            self.local_open = False  # the service is back: it decides again
        elif self.local_open:
            screen = "hidden"  # opened with F8 while the service is down
        if screen != self.screen:
            if self.screen in ("bar", "lobby") and screen not in ("bar", "lobby"):
                self.chat_close()  # the session ended: the next user must not see this conversation
            self.desktop.reset()
            self.startblock.set(screen not in ("bar", "hidden"))
            if screen != "hidden":
                self.tray.hide()
            log.info("screen: %s -> %s", self.screen or "-", screen)
            self.screen = screen
            self.warned.clear()
            getattr(self, "show_" + screen)()
        elif screen == "login":
            self.update_login_hint()
            lt = getattr(self, "login_title", None)
            if lt is not None and lt.winfo_exists():
                lt.config(text=texts.login_title(state))  # changed in the panel
        elif screen == "locked" and (state or {}).get("lock_message") != getattr(self, "shown_lock_message", None):
            self.show_locked()  # e.g. an admin lock that turned into a quarantine

    def _tick(self) -> None:
        if self.screen == "login":
            try:
                if self.root.focus_get() is None:  # another window has the keyboard
                    self.focus_login()
            except Exception:
                pass
        if self.startblock.active:
            self.startblock.set(True)
        try:
            st = self.state or {}
            # the desktop (explorer as a system program in the catalog) shows behind
            # every kiosk screen; before login the service lets only system programs run
            if self.screen != "hidden" and st.get("desktop"):
                self.desktop.ensure()
            # File Explorer windows: closed unless File Explorer is an allowed program
            # (after F8 / maintenance everything is allowed)
            if self.screen != "hidden" and not (self.screen == "bar" and st.get("file_explorer")):
                self.desktop.close_folders()
        except Exception:  # never let the desktop helper stop the Shell
            log.exception("desktop helper")
        if self.screen == "bar" and self.state and self.state.get("session"):
            # local countdown between service updates; the service enforces the real end
            s = self.state["session"]
            rem = max(0, s.get("allowed_sec", 0) - (int(time.time()) - s.get("allowed_at", int(time.time()))))
            self.time_var.set(texts.fmt_remaining(rem))
            t = texts.warning_for(rem, self.warned)
            if t:
                self.warned.update(x for x in texts.WARN_AT if rem <= x)
                self.popup(texts.warning_text(t, bool(s.get("closing"))))
        self.root.after(1000, self._tick)

    # ---------- screens ----------
    def title(self, parent, text, size=26):
        return tk.Label(parent, text=text, font=(FONT, size, "bold"), fg=FG, bg=BG)

    def footer(self) -> None:
        """The station's number and version, small in the corner (always, for support)."""
        t = texts.station_footer(self.state)
        if t:
            tk.Label(self.body, text=t, font=(FONT, 10), fg=SUB, bg=BG).place(relx=0.01, rely=0.99, anchor="sw")

    def station_label(self, parent):
        if self.state and self.state.get("show_station_id", True):
            tk.Label(parent, text=f"עמדה {self.state.get('station_id', '')}", font=(FONT, 14), fg=SUB, bg=BG).pack(pady=(0, 20))

    def show_updating(self) -> None:
        self.fullscreen(True)
        self.clear()
        wrap = tk.Frame(self.body, bg=BG)
        wrap.place(relx=0.5, rely=0.45, anchor="center")
        self.title(wrap, "⏳ העמדה בעדכון").pack(pady=8)
        sid = (self.state or {}).get("station_id") or getattr(self, "updating_station", "")
        tk.Label(wrap, text=texts.updating_text(sid), font=(FONT, 16), fg=FG, bg=BG, justify="center").pack(pady=10)
        self.footer()

    def show_unavailable(self) -> None:
        self.fullscreen(True)
        self.clear()
        wrap = tk.Frame(self.body, bg=BG)
        wrap.place(relx=0.5, rely=0.45, anchor="center")
        self.title(wrap, "העמדה לא זמינה").pack(pady=8)
        tk.Label(wrap, text=texts.error_text("service_unavailable"), font=(FONT, 14), fg=SUB, bg=BG).pack()

    def show_hidden(self) -> None:
        self.clear()
        if not WINDOWED:
            self.root.attributes("-fullscreen", False)
        self.root.withdraw()
        # the station is open (F8 exit / maintenance): a tray icon brings the lock back
        self.tray.show(self.state)

    def relock(self) -> None:
        if self.local_open and self.state is None:  # the service is down: just lock the screen again
            self.local_open = False
            self.screen = ""
            self.apply(None)
            return
        self.background(lambda: self.client.call("relock"), self.on_result)

    def open_tool_with_uac(self, act: str) -> None:
        """Fallback for an older station service: Windows asks for administrator rights."""
        import sys
        if act == "local_admin":
            exe = os.path.join(os.path.dirname(sys.executable), "kiosk-local-admin.exe")
            try:
                os.startfile(exe)
            except OSError as e:
                self.popup(f"לא נפתח כלי הניהול: {e}")
            return
        for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")):
            exe = os.path.join(base or "", "TSOOL GEE", "Kosher Explorer", "KosherExplorer.exe")
            if base and os.path.exists(exe):
                try:
                    import ctypes
                    ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, "--settings", None, 1)
                except Exception as e:
                    self.popup(f"לא נפתחו הגדרות הסייר: {e}")
                return
        self.popup("סייר הקבצים לא מותקן בעמדה")

    def tray_action(self, act: str) -> None:
        """The tray menu while the kiosk is open for maintenance."""
        import subprocess
        import sys
        import webbrowser
        st = self.state or {}
        if act == "relock":
            self.relock()
        elif act == "show_window":
            self.tray.show_window()
        elif act in ("local_admin", "explorer_settings"):
            # opened by the station service with its own rights: no Windows administrator password
            def done(_r, err, act=act):
                if err in ("unknown_method", "not_implemented"):
                    self.open_tool_with_uac(act)  # an older service: the Windows prompt as before
                elif err:
                    self.popup(texts.error_text(err))
            self.background(lambda: self.client.call("admin_tool", app=act), done)
        elif act in ("panel_local", "panel_public") and st.get(act):
            webbrowser.open(st[act])
        elif act == "restart_shell":
            self.quit_for_restart()  # the service starts the kiosk screen again within seconds
        elif act == "restart_all":
            def done(_r, err):
                if err:
                    self.popup("ההפעלה מחדש נכשלה: " + texts.error_text(err))
                else:
                    self.quit_for_restart()
            self.background(lambda: self.client.call("restart_service"), done)

    def quit_for_restart(self) -> None:
        self.tray.hide()
        self.root.after(300, self.root.destroy)

    def show_locked(self) -> None:
        self.fullscreen(True)
        self.clear()
        self.footer()
        wrap = tk.Frame(self.body, bg=BG)
        wrap.place(relx=0.5, rely=0.45, anchor="center")
        self.title(wrap, "העמדה נעולה").pack(pady=8)
        self.station_label(wrap)
        self.shown_lock_message = (self.state or {}).get("lock_message")
        msg = self.shown_lock_message or "פנו לאחראי"
        tk.Label(wrap, text=msg, font=(FONT, 15), fg=SUB, bg=BG, wraplength=700).pack()

    def show_login(self) -> None:
        self.fullscreen(True)
        self.clear()
        self.footer()
        wrap = tk.Frame(self.body, bg=BG)
        wrap.place(relx=0.5, rely=0.45, anchor="center")
        self.login_title = self.title(wrap, texts.login_title(self.state))
        self.login_title.pack(pady=(0, 6))
        self.station_label(wrap)
        tk.Label(wrap, text="תעודת זהות", fg="#CBD9EA", bg=BG, font=(FONT, 12)).pack(anchor="e")
        self.e_id = tk.Entry(wrap, font=(FONT, 16), justify="center", width=22)
        self.e_id.pack(pady=(0, 12))
        tk.Label(wrap, text="סיסמה", fg="#CBD9EA", bg=BG, font=(FONT, 12)).pack(anchor="e")
        self.e_pw = tk.Entry(wrap, font=(FONT, 16), justify="center", width=22, show="●")
        self.e_pw.pack(pady=(0, 8))
        self.login_msg = tk.Label(wrap, text="", fg=ERR, bg=BG, font=(FONT, 12), wraplength=420)
        self.login_msg.pack(pady=(2, 10))
        self.login_btn = tk.Button(wrap, text="כניסה", font=(FONT, 15, "bold"), width=16, command=self.do_login)
        self.login_btn.pack()
        self.e_id.bind("<Return>", lambda e: self.e_pw.focus_set())
        # a full ID (9 digits) moves to the password by itself
        self.e_id.bind("<KeyRelease>", lambda e: texts.id_complete(self.e_id.get()) and e.keysym not in ("BackSpace", "Delete") and self.e_pw.focus_set())
        self.e_pw.bind("<Return>", lambda e: self.do_login())
        # the cursor blinks only where the keyboard really goes
        for e in (self.e_id, self.e_pw):
            e.bind("<FocusIn>", lambda ev: ev.widget.config(insertontime=600))
            e.bind("<FocusOut>", lambda ev: ev.widget.config(insertontime=0))
        # straight into the ID field, without a click: now and again shortly after
        # (at start / after a logout another window may still hold the focus)
        for ms in (50, 400, 1500):
            self.root.after(ms, self.focus_login)
        self.update_login_hint()

    def focus_login(self) -> None:
        """Put the keyboard in the ID field of the login screen (unless the user is already typing the password)."""
        e = getattr(self, "e_id", None)
        if self.screen != "login" or e is None or not e.winfo_exists():
            return
        try:
            cur = self.root.focus_get()
        except Exception:
            cur = None
        if cur is getattr(self, "e_pw", None):
            return
        try:
            self.root.lift()
            self.root.focus_force()
            e.focus_force()
            e.icursor("end")
        except Exception:
            pass

    def update_login_hint(self) -> None:
        if not self.state or not hasattr(self, "login_btn") or not self.login_btn.winfo_exists():
            return
        can = self.state.get("can_login", False)
        self.login_btn.config(state="normal" if can else "disabled")
        if not can and self.state.get("mode") == "offline":
            self.login_msg.config(text=texts.error_text("offline"))
        elif can and self.login_msg.cget("text") == texts.error_text("offline"):
            self.login_msg.config(text="")

    def do_login(self, force: bool = False) -> None:
        nid, pw = self.e_id.get().strip(), self.e_pw.get()
        if not nid or not pw:
            return
        self.login_btn.config(state="disabled")
        self.login_msg.config(text="בודק…", fg=SUB)

        def done(r, err):
            if not self.login_btn.winfo_exists():
                return
            self.login_btn.config(state="normal")
            if err is None:
                if isinstance(r, dict) and r.get("kiosk_admin"):
                    self.confirm("שלום " + (r.get("display_name") or "") + "\nאתם מנהלי קיוסק. מה לעשות?",
                                 "כניסה רגילה", lambda: None, "יציאה מהקיוסק", self.admin_exit)
                return  # success: the watcher switches the screen
            if err.code == "already_logged_in":
                text, offer = texts.concurrent_question(err.detail)
                self.login_msg.config(text="", fg=ERR)
                if offer:
                    self.confirm(text, "לנתק ולהיכנס כאן", lambda: self.do_login(force=True), "ביטול",
                                 lambda: self.e_pw.delete(0, "end"))
                else:
                    self.login_msg.config(text=text, fg=ERR)
                    self.e_pw.delete(0, "end")
                return
            self.login_msg.config(text=texts.error_text(err.code), fg=ERR)
            self.e_pw.delete(0, "end")
        done.wants_detail = True
        params = dict(national_id=nid, password=pw)
        if force:
            params["force"] = True
        self.background(lambda: self.client.call("login", **params), done)

    def show_lobby(self) -> None:
        self.fullscreen(True)
        self.clear()
        self.footer()
        wrap = tk.Frame(self.body, bg=BG)
        wrap.place(relx=0.5, rely=0.42, anchor="center")
        sess = (self.state or {}).get("session") or {}
        self.title(wrap, f"שלום {sess.get('display_name', '')}").pack(pady=(0, 4))
        self.station_label(wrap)
        info = tk.Label(wrap, text="טוען נתונים…", font=(FONT, 15), fg=FG, bg=BG, justify="right")
        info.pack(pady=8)
        hist = tk.Label(wrap, text="", font=(FONT, 12), fg=SUB, bg=BG, justify="right")
        hist.pack(pady=(4, 18))
        row = tk.Frame(wrap, bg=BG)
        row.pack()
        tk.Button(row, text="כניסה למחשב", font=(FONT, 15, "bold"), width=14,
                  command=lambda: self.background(lambda: self.client.call("enter"), self.on_result)).pack(side="right", padx=6)
        tk.Button(row, text="יציאה", font=(FONT, 15), width=10, command=self.do_logout).pack(side="right", padx=6)
        if ((self.state or {}).get("session") or {}).get("kiosk_admin"):
            tk.Button(row, text="יציאה מהקיוסק", font=(FONT, 15), command=self.admin_exit).pack(side="right", padx=6)
            self.auto_update_row(wrap)
        more = tk.Frame(wrap, bg=BG)
        more.pack(pady=(14, 0))
        tk.Button(more, text="✉ פנייה לאחראי", font=(FONT, 13), command=self.contact_admin).pack(side="right", padx=6)
        tk.Button(more, text="🖨 חיוב על הדפסה", font=(FONT, 13), command=self.self_print).pack(side="right", padx=6)

        def done(p, err):
            if not info.winfo_exists():
                return
            if err:
                info.config(text=texts.error_text(err))
                return
            self.personal = p  # the conversation history for "contact the administrator"
            lines = [f"זמן בחשבון: {texts.fmt_duration(p.get('time_sec'))}",
                     f"קרדיט: {texts.fmt_money(p.get('credit_agorot'))}",
                     f"אפשר להשתמש עכשיו: {texts.fmt_duration(p.get('allowed_sec'))}"]
            lines += texts.quota_lines(p.get("quotas"))
            if p.get("lobby_left_sec"):
                lines.append(f"המסך הזה ייסגר בעוד {texts.fmt_duration(p['lobby_left_sec'])} אם לא תיכנסו")
            info.config(text="\n".join(lines))
            ss = [s for s in (p.get("sessions") or []) if s.get("State") == "closed"][:5]
            if ss:
                hist.config(text="שימושים אחרונים\n" + "\n".join(
                    f"{time.strftime('%d/%m %H:%M', time.localtime(s['StartedAt']))} · עמדה {s['StationID']} · {texts.fmt_duration(s['SecondsUsed'])}"
                    for s in ss))
        self.background(lambda: self.client.call("personal"), done)

    def show_bar(self) -> None:
        self.fullscreen(False)
        self.clear()
        bar = tk.Frame(self.body, bg=BG)
        bar.pack(fill="both", expand=True, padx=8, pady=6)
        self.time_var = tk.StringVar(value="")
        grip = tk.Label(bar, text="⋮⋮", fg=SUB, bg=BG, font=(FONT, 14), cursor="sb_h_double_arrow")
        grip.pack(side="right", padx=(0, 6))
        t1 = tk.Label(bar, text="זמן נותר", fg=SUB, bg=BG, font=(FONT, 11))
        t1.pack(side="right")
        t2 = tk.Label(bar, textvariable=self.time_var, fg=FG, bg=BG, font=(FONT, 14, "bold"), width=8)
        t2.pack(side="right")
        # drag the bar by the handle or any non-button part (how: the panel's "bar_mode")
        mode = self.bar_mode()
        grip.config(cursor={"free": "fleur", "top": "sb_h_double_arrow"}.get(mode, "arrow"), text="" if mode == "fixed" else "⋮⋮")
        for w in (bar, grip, t1, t2):
            w.bind("<ButtonPress-1>", self._drag_start)
            w.bind("<B1-Motion>", self._drag_move)
            w.bind("<ButtonRelease-1>", self._drag_end)
        tk.Button(bar, text="יציאה", command=self.do_logout).pack(side="left", padx=4)
        sess = (self.state or {}).get("session") or {}
        if sess.get("kiosk_admin"):  # a kiosk admin may open the station (maintenance)
            tk.Button(bar, text="יציאה מהקיוסק", command=self.admin_exit).pack(side="left", padx=4)
        self.apps_btn = tk.Menubutton(bar, text="תוכנות ▾", relief="raised")
        self.apps_btn.pack(side="left", padx=4)
        menu = tk.Menu(self.apps_btn, tearoff=0)
        self.apps_btn["menu"] = menu

        def got(apps, err):
            if err or not self.apps_btn.winfo_exists():
                return
            for a in apps or []:
                menu.add_command(label=a["name"], command=lambda i=a["id"]: self.background(
                    lambda: self.client.call("launch", app=i), self.on_result))
            if not apps:
                menu.add_command(label="(אין תוכנות מורשות)", state="disabled")
        self.background(lambda: self.client.call("apps"), got)

    def _drag_start(self, e) -> None:
        self._drag_dx = e.x_root - self.root.winfo_x()
        self._drag_dy = e.y_root - self.root.winfo_y()
        self._dragged = False

    def _drag_move(self, e) -> None:
        mode = self.bar_mode()
        if self.screen != "bar" or mode == "fixed":
            return
        w, h = self.root.winfo_width(), self.root.winfo_height()
        x = max(0, min(self.root.winfo_screenwidth() - w, e.x_root - self._drag_dx))
        y = max(0, min(self.root.winfo_screenheight() - h, e.y_root - self._drag_dy)) if mode == "free" else 0
        if WINDOWED and mode != "free":
            y = self.root.winfo_y()
        self.bar_x, self.bar_y, self._dragged = x, y, True
        self.root.geometry(f"+{x}+{y}")

    def _drag_end(self, _e) -> None:
        if self._dragged and self.bar_x is not None:  # the next user finds it here too
            self._dragged = False
            x, y = self.bar_x, self.bar_y
            self.background(lambda: self.client.call("bar_pos", x=x, y=y), lambda _r, _err: None)

    def auto_update_row(self, parent) -> None:
        """Kiosk admins: this station's automatic update. Saved on the server (the panel can set it back)."""
        st = self.state or {}
        mode = st.get("auto_update_mode") or ""
        on = bool(st.get("auto_update"))
        box = tk.Frame(parent, bg=BG)
        box.pack(pady=(16, 0))
        how = {"": " (כמו כל העמדות)", "on": " (נקבע לעמדה הזו)", "off": " (נקבע לעמדה הזו)"}.get(mode, "")
        tk.Label(box, text="עדכון אוטומטי לעמדה הזו: " + ("פעיל" if on else "כבוי") + how,
                 font=(FONT, 12), fg=SUB, bg=BG).pack(side="right", padx=6)

        def setm(m):
            def done(_r, err):
                if err:
                    self.on_result(None, err)
                else:
                    self.popup("נשמר בשרת. אפשר לשנות את זה גם מלוח הניהול.")
            self.background(lambda: self.client.call("auto_update", mode=m), done)
        if on:
            tk.Button(box, text="כיבוי", font=(FONT, 12), command=lambda: setm("off")).pack(side="right", padx=3)
        else:
            tk.Button(box, text="הפעלה", font=(FONT, 12), command=lambda: setm("on")).pack(side="right", padx=3)
        if mode:
            tk.Button(box, text="כמו כל העמדות", font=(FONT, 12), command=lambda: setm("")).pack(side="right", padx=3)

    def admin_exit(self) -> None:
        """A kiosk admin leaves the kiosk: the station opens for maintenance (like F8 + password)."""
        self.background(lambda: self.client.call("admin_exit"), self.on_result)

    def do_logout(self) -> None:
        self.background(lambda: self.client.call("logout"), self.on_result)

    def on_result(self, _r, err) -> None:
        if err:
            log.warning("service call failed: %s", err)
            self.popup(texts.error_text(err))

    # ---------- dialogs ----------
    def popup(self, text: str) -> None:
        top = tk.Toplevel(self.root, bg=BG)
        top.attributes("-topmost", True)
        top.overrideredirect(True)
        tk.Label(top, text=text, fg=FG, bg=BG, font=(FONT, 14), wraplength=520, padx=24, pady=18).pack()
        tk.Button(top, text="אישור", command=top.destroy).pack(pady=(0, 14))
        top.update_idletasks()
        x = (top.winfo_screenwidth() - top.winfo_width()) // 2
        y = (top.winfo_screenheight() - top.winfo_height()) // 3
        top.geometry(f"+{x}+{y}")
        top.after(20000, lambda: top.winfo_exists() and top.destroy())

    # ---------- chat with the administrator ----------
    def cursor_label(self, text: str) -> None:
        """The administrator's name next to the mouse while they control the station (like AnyDesk)."""
        top = getattr(self, "label_top", None)
        if not text:
            if top is not None:
                try:
                    top.destroy()
                except Exception:
                    pass
                self.label_top = None
            return
        if top is None:
            top = tk.Toplevel(self.root)
            top.overrideredirect(True)
            top.attributes("-topmost", True)
            try:
                top.attributes("-alpha", 0.9)
            except Exception:
                pass
            self.label_var = tk.StringVar()
            tk.Label(top, textvariable=self.label_var, bg="#E67814", fg="white", font=(FONT, 10, "bold"), padx=6, pady=1).pack()
            self.label_top = top

            def follow():
                if self.label_top is None or not self.label_top.winfo_exists():
                    return
                x, y = self.root.winfo_pointerxy()
                self.label_top.geometry(f"+{x + 16}+{y + 18}")
                self.label_top.lift()
                self.label_top.after(40, follow)
            follow()
        self.label_var.set(f"🖱 {text}")

    def contact_admin(self) -> None:
        """The user writes to the administrator (in the panel: "requests", per user),
        with the conversation so far (also answers that came while they were away)."""
        self.chat_close()
        self.chat_message("", title="פנייה לאחראי — מה שתכתבו יופיע בלוח הניהול")
        history = (getattr(self, "personal", None) or {}).get("chat") or []
        for m in history[-15:]:
            self.chat_line(texts.chat_history_line(m), mine=not m.get("from_admin"), prefix=False)
        if not history:
            self.chat_line("עוד לא היו פניות. כתבו כאן ולחצו שליחה.", mine=True, prefix=False)

    def self_print(self) -> None:
        """The user charges themself for pages printed elsewhere (a printer that is not on this station)."""
        top = tk.Toplevel(self.root, bg=BG)
        top.attributes("-topmost", True)
        top.overrideredirect(True)
        tk.Label(top, text="חיוב על הדפסה", fg=FG, bg=BG, font=(FONT, 15, "bold")).pack(padx=24, pady=(16, 4))
        tk.Label(top, text="הדפסתם במדפסת אחרת? רשמו כמה דפים, והסכום יורד מהקרדיט שלכם.",
                 fg=SUB, bg=BG, font=(FONT, 11), wraplength=420, justify="right").pack(padx=24)
        row = tk.Frame(top, bg=BG)
        row.pack(pady=10)
        tk.Label(row, text="מספר דפים", fg=FG, bg=BG, font=(FONT, 13)).pack(side="right", padx=6)
        pages = tk.Spinbox(row, from_=1, to=500, width=5, font=(FONT, 14), justify="center")
        pages.pack(side="right")
        color = tk.BooleanVar(value=False)
        tk.Checkbutton(top, text="הדפסה בצבע", variable=color, fg=FG, bg=BG, selectcolor=BG, activebackground=BG,
                       font=(FONT, 12)).pack()
        msg = tk.Label(top, text="", fg=ERR, bg=BG, font=(FONT, 11))
        msg.pack(pady=4)
        btns = tk.Frame(top, bg=BG)
        btns.pack(pady=(0, 14))

        def submit():
            try:
                n = int(pages.get())
            except ValueError:
                n = 0
            if not 1 <= n <= 500:
                msg.config(text="מספר דפים בין 1 ל-500")
                return
            msg.config(text="מחייב…", fg=SUB)

            def done(r, err):
                if not top.winfo_exists():
                    return
                if err:
                    msg.config(text=texts.error_text(err), fg=ERR)
                    return
                top.destroy()
                self.popup(texts.self_print_text(n, r or {}))
                if self.screen == "lobby":
                    self.show_lobby()  # the balance on the screen changed
            self.background(lambda: self.client.call("self_print", sheets=n, color=color.get()), done)
        tk.Button(btns, text="חיוב", command=submit).pack(side="right", padx=4)
        tk.Button(btns, text="ביטול", command=top.destroy).pack(side="right", padx=4)
        top.update_idletasks()
        top.geometry(f"+{(top.winfo_screenwidth() - top.winfo_width()) // 2}+{(top.winfo_screenheight() - top.winfo_height()) // 3}")
        top.grab_set()
        pages.focus_force()

    def chat_message(self, text: str, title: str = "הודעה מהאחראי") -> None:
        """A message from the administrator, with a box to answer (like a chat).
        text="" opens it empty (the user writes first: a request to the administrator)."""
        if self.chat_top is None or not self.chat_top.winfo_exists():
            top = tk.Toplevel(self.root, bg=BG)
            top.attributes("-topmost", True)
            top.overrideredirect(True)
            self.chat_top = top
            tk.Label(top, text=title, fg=SUB, bg=BG, font=(FONT, 11)).pack(anchor="e", padx=16, pady=(12, 0))
            self.chat_log = tk.Frame(top, bg=BG)
            self.chat_log.pack(fill="both", padx=16)
            row = tk.Frame(top, bg=BG)
            row.pack(fill="x", padx=16, pady=10)
            self.chat_entry = tk.Entry(row, font=(FONT, 13), justify="right", width=34)
            self.chat_entry.pack(side="right", fill="x", expand=True)
            self.chat_entry.bind("<Return>", lambda e: self.chat_send())
            tk.Button(row, text="שליחה", command=self.chat_send).pack(side="right", padx=(0, 6))
            self.chat_status = tk.Label(top, text="", fg=SUB, bg=BG, font=(FONT, 10))
            self.chat_status.pack(anchor="e", padx=16)
            tk.Button(top, text="סגירה", command=self.chat_close).pack(pady=(0, 12))
        if text:
            self.chat_line(text, mine=False)
        self.chat_top.update_idletasks()
        x = (self.chat_top.winfo_screenwidth() - self.chat_top.winfo_width()) // 2
        y = (self.chat_top.winfo_screenheight() - self.chat_top.winfo_height()) // 3
        self.chat_top.geometry(f"+{x}+{y}")
        self.chat_top.after(50, self._chat_focus)

    def _chat_focus(self) -> None:
        if self.chat_top and self.chat_top.winfo_exists():
            self.chat_top.focus_force()
            self.chat_entry.focus_set()

    def chat_line(self, text: str, mine: bool, prefix: bool = True) -> None:
        tk.Label(self.chat_log, text=("אני: " if mine and prefix else "") + text, fg=SUB if mine else FG, bg=BG,
                 font=(FONT, 12 if mine else 14), wraplength=520, justify="right").pack(anchor="e", pady=2)

    def chat_send(self) -> None:
        text = self.chat_entry.get().strip()
        if not text:
            return
        self.chat_entry.delete(0, "end")
        self.chat_line(text, mine=True)
        self.chat_status.config(text="שולח…")

        def done(_r, err):
            if self.chat_top and self.chat_top.winfo_exists():
                self.chat_status.config(text=("לא נשלח: " + texts.error_text(err)) if err else "✓ נשלח לאחראי")
        self.background(lambda: self.client.call("reply", text=text), done)

    def chat_close(self) -> None:
        if self.chat_top and self.chat_top.winfo_exists():
            self.chat_top.destroy()
        self.chat_top = None

    def confirm(self, text: str, yes: str, on_yes, no: str, on_no=None) -> None:
        top = tk.Toplevel(self.root, bg=BG)
        top.attributes("-topmost", True)
        top.overrideredirect(True)
        tk.Label(top, text=text, fg=FG, bg=BG, font=(FONT, 14), wraplength=520, padx=24, pady=18, justify="center").pack()
        row = tk.Frame(top, bg=BG)
        row.pack(pady=(0, 14))

        def pick(fn):
            top.destroy()
            if fn:
                fn()
        tk.Button(row, text=yes, font=(FONT, 12, "bold"), command=lambda: pick(on_yes)).pack(side="right", padx=6)
        tk.Button(row, text=no, font=(FONT, 12), command=lambda: pick(on_no)).pack(side="right", padx=6)
        top.update_idletasks()
        top.geometry(f"+{(top.winfo_screenwidth() - top.winfo_width()) // 2}+{(top.winfo_screenheight() - top.winfo_height()) // 3}")
        top.grab_set()

    def ask_exit(self) -> None:
        """F8: the only way out of the kiosk (exit password, checked by the service)."""
        if self.exit_dialog is not None and self.exit_dialog.winfo_exists():
            self.exit_dialog.lift()
            return
        top = self.exit_dialog = tk.Toplevel(self.root, bg="#222")
        top.attributes("-topmost", True)
        top.overrideredirect(True)
        tk.Label(top, text="סיסמת יציאה", fg=FG, bg="#222", font=(FONT, 13)).pack(padx=24, pady=(16, 6))
        e = tk.Entry(top, show="●", font=(FONT, 14), justify="center", width=18)
        e.pack(padx=24)
        msg = tk.Label(top, text="", fg=ERR, bg="#222", font=(FONT, 11))
        msg.pack(pady=4)
        row = tk.Frame(top, bg="#222")
        row.pack(pady=(0, 14))

        def submit(*_):
            pw = e.get()
            e.delete(0, "end")

            def done(_r, err):
                if not top.winfo_exists():
                    return
                if err == "service_unavailable":
                    # the service is down: F8 must still work, check the password here
                    res = localexit.check(pw)
                    if res == "ok":
                        top.destroy()
                        self.local_open = True
                        self.screen = ""
                        self.apply(None)  # hidden: the desktop, the tray icon and the Start button are back
                        self.popup("העמדה נפתחה. שירות הקיוסק לא פועל כרגע, ולכן אין נעילה עד שהוא יחזור.")
                    else:
                        msg.config(text=texts.error_text("bad_exit_password" if res == "bad" else "exit_disabled"))
                    return
                if err:
                    msg.config(text=texts.error_text(err))
                else:
                    top.destroy()  # the service enters maintenance; the watcher hides the Shell
            self.background(lambda: self.client.call("exit_kiosk", password=pw), done)
        tk.Button(row, text="אישור", command=submit).pack(side="right", padx=4)
        tk.Button(row, text="ביטול", command=top.destroy).pack(side="right", padx=4)
        e.bind("<Return>", submit)
        e.bind("<Escape>", lambda ev: top.destroy())
        top.update_idletasks()
        top.geometry(f"+{(top.winfo_screenwidth() - top.winfo_width()) // 2}+{(top.winfo_screenheight() - top.winfo_height()) // 3}")
        top.after(60000, lambda: top.winfo_exists() and top.destroy())
        top.grab_set()
        e.focus_force()


def main() -> None:
    Shell().run()


if __name__ == "__main__":
    main()
