"""The look of the kiosk screens: a dark card with cyan/emerald accents.

tkinter has no CSS, so the card, the fields and the buttons are drawn on canvases.
Colors that are semi-transparent in the design are mixed here with what is behind
them (mix), because Tk has no alpha.
"""
from __future__ import annotations

import math
import tkinter as tk

FONT = "Segoe UI"

BG = "#0E2A47"  # the screen behind the card (unchanged; a background image comes later)
CARD = "#0B2031"
TEXT = "#F1F5F9"
TEXT2 = "#94A3B8"
MUTED = "#64748B"
LABEL = "#E2E8F0"
CYAN = "#06B6D4"
EMERALD = "#10B981"
SKY = "#38BDF8"
FOCUS = "#22D3EE"
ERROR = "#F87171"
SUCCESS = "#34D399"
AMBER = "#FBBF24"
BTN_TEXT = "#03151E"
KEY = "#010203"  # the bar window's transparent color (its rounded corners); used nowhere else


def mix(fg: str, bg: str, a: float) -> str:
    """fg over bg with opacity a (0..1), as a solid color."""
    f = [int(fg[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(bg[i:i + 2], 16) for i in (1, 3, 5)]
    return "#" + "".join(f"{round(x * a + y * (1 - a)):02x}" for x, y in zip(f, b))


CARD_BORDER = mix(SKY, CARD, 0.28)
INPUT = mix("#06121C", CARD, 0.7)
INPUT_BORDER = mix("#94A3B8", INPUT, 0.24)
INPUT_HOVER = mix("#94A3B8", INPUT, 0.42)
BOX = mix("#06121C", CARD, 0.6)
BOX_BORDER = mix("#94A3B8", BOX, 0.18)
GHOST = mix("#0F172A", CARD, 0.6)
GHOST_HOVER = mix("#1E293B", CARD, 0.85)
GHOST_BORDER = mix("#94A3B8", CARD, 0.3)
LINE = mix("#94A3B8", CARD, 0.12)


def round_rect(c: tk.Canvas, x1, y1, x2, y2, r, **kw):
    r = max(0, min(r, (x2 - x1) / 2, (y2 - y1) / 2))
    pts = (x1 + r, y1, x1 + r, y1, x2 - r, y1, x2 - r, y1, x2, y1, x2, y1 + r, x2, y1 + r, x2, y2 - r,
           x2, y2 - r, x2, y2, x2 - r, y2, x2 - r, y2, x1 + r, y2, x1 + r, y2, x1, y2, x1, y2 - r,
           x1, y2 - r, x1, y1 + r, x1, y1 + r, x1, y1)
    return c.create_polygon(pts, smooth=True, **kw)


def _lerp(c1: str, c2: str, t: float) -> str:
    return mix(c2, c1, t)


def accent_line(c: tk.Canvas, x1: int, x2: int, y: int, under: str, tag: str = "bg") -> None:
    """The thin cyan→emerald light along the top of a card, fading out at both ends."""
    n = max(1, x2 - x1)
    for i in range(n):
        t = i / n
        if t < 1 / 3:
            col, a = CYAN, t * 3
        elif t < 2 / 3:
            col, a = _lerp(CYAN, EMERALD, (t - 1 / 3) * 3), 1.0
        else:
            col, a = EMERALD, (1 - t) * 3
        c.create_line(x1 + i, y, x1 + i, y + 2, fill=mix(col, under, a), tags=tag)


def alive(w) -> bool:
    try:
        return bool(w.winfo_exists())
    except tk.TclError:
        return False


class Card(tk.Canvas):
    """A rounded box; put widgets in .inner (a Frame). It grows with its content."""

    def __init__(self, parent, outside=BG, fill=CARD, outline=CARD_BORDER, radius=24, padx=30, pady=28,
                 width=0, accent=True):
        super().__init__(parent, bg=outside, highlightthickness=0, bd=0)
        self.fill, self.outline, self.radius, self.accent = fill, outline, radius, accent
        self.padx, self.pady = padx, pady
        self.inner = tk.Frame(self, bg=fill)
        if width:
            tk.Frame(self.inner, bg=fill, width=width, height=0).pack()  # keeps the content width
        self.create_window(padx, pady, window=self.inner, anchor="nw")
        self.inner.bind("<Configure>", lambda e: self.redraw())

    def redraw(self) -> None:
        w = self.inner.winfo_reqwidth() + 2 * self.padx
        h = self.inner.winfo_reqheight() + 2 * self.pady
        self.config(width=w, height=h)
        self.delete("bg")
        round_rect(self, 1, 1, w - 2, h - 2, self.radius, fill=self.fill, outline=self.outline, width=1, tags="bg")
        if self.accent:
            accent_line(self, int(w * 0.15), int(w * 0.85), 1, self.fill)
        self.tag_lower("bg")


class Pill(tk.Canvas):
    """A small rounded tag; kind "status" has a pulsing dot (green = ok, amber = not)."""

    def __init__(self, parent, text="", kind="clock", under=CARD):
        super().__init__(parent, bg=under, highlightthickness=0, bd=0, height=26)
        self.under, self.kind, self.ok = under, kind, True
        self.font = (FONT, 9, "bold") if kind == "status" else (FONT, 9)
        self._dim = False
        self.set(text)
        if kind == "status":
            self.after(1000, self._pulse)

    def set(self, text: str, ok: bool | None = None) -> None:
        if ok is not None:
            self.ok = ok
        self.text = text
        self.delete("all")
        tid = self.create_text(0, 13, text=text, font=self.font, anchor="w")
        x1, _, x2, _ = self.bbox(tid)
        tw = x2 - x1
        dot = 15 if self.kind == "status" else 0
        w = tw + 22 + dot
        self.config(width=w)
        if self.kind == "status":
            col = EMERALD if self.ok else AMBER
            fill, line, fg = mix(col, self.under, 0.12), mix(col, self.under, 0.3), ("#6EE7B7" if self.ok else "#FCD34D")
        else:
            fill, line, fg = mix("#0F172A", self.under, 0.45), mix("#94A3B8", self.under, 0.16), TEXT2
        round_rect(self, 1, 1, w - 2, 25, 12, fill=fill, outline=line)
        self.coords(tid, 11, 13)
        self.itemconfig(tid, fill=fg)
        self.tag_raise(tid)
        if self.kind == "status":
            # RTL: the dot is on the right, before the text
            self.coords(tid, 11, 13)
            self.dot = self.create_oval(w - 19, 9, w - 11, 17, outline="", fill=col)
            self._dim = False

    def _pulse(self) -> None:
        if not alive(self):
            return
        col = EMERALD if self.ok else AMBER
        self._dim = not self._dim
        try:
            self.itemconfig(self.dot, fill=mix(col, self.under, 0.4) if self._dim else col)
        except tk.TclError:
            return
        self.after(1000, self._pulse)


def draw_monitor(c: tk.Canvas, ox: float, oy: float, size: float, color: str, width=2) -> None:
    """The terminal icon of the design (24×24 viewBox) at (ox, oy), size px."""
    s = size / 24
    p = lambda x, y: (ox + x * s, oy + y * s)
    round_rect(c, *p(2, 3), *p(22, 17), 2.5 * s, fill="", outline=color, width=width)
    c.create_line(*p(8, 21), *p(16, 21), fill=color, width=width, capstyle="round")
    c.create_line(*p(12, 17), *p(12, 21), fill=color, width=width, capstyle="round")
    c.create_line(*p(7, 8), *p(10, 10.5), *p(7, 13), fill=color, width=width, capstyle="round", joinstyle="round")
    c.create_line(*p(12, 13), *p(17, 13), fill=color, width=width, capstyle="round")


class Badge(tk.Canvas):
    """The rounded square with the computer icon above the title."""

    def __init__(self, parent, under=CARD, size=72):
        super().__init__(parent, bg=under, highlightthickness=0, bd=0, width=size, height=size)
        round_rect(self, 1, 1, size - 2, size - 2, 20, fill=mix(CYAN, under, 0.17), outline=mix(FOCUS, under, 0.4))
        ic = size * 0.53
        draw_monitor(self, (size - ic) / 2, (size - ic) / 2, ic, SKY, width=2)


def _icon(c: tk.Canvas, kind: str, ox: float, oy: float, color: str, tag: str) -> None:
    s = 20 / 24
    p = lambda x, y: (ox + x * s, oy + y * s)
    kw = dict(fill=color, width=1.6, capstyle="round", tags=tag)
    if kind == "id":
        round_rect(c, *p(2, 4), *p(22, 20), 3 * s, fill="", outline=color, width=1.6, tags=tag)
        round_rect(c, *p(6, 8), *p(11, 13), 1, fill="", outline=color, width=1.6, tags=tag)
        c.create_line(*p(14, 9), *p(19, 9), **kw)
        c.create_line(*p(14, 13), *p(19, 13), **kw)
        c.create_line(*p(6, 16.5), *p(18, 16.5), **kw)
    elif kind == "lock":
        round_rect(c, *p(4, 11), *p(20, 21), 2.5 * s, fill="", outline=color, width=1.6, tags=tag)
        c.create_arc(*p(8, 3), *p(16, 11), start=0, extent=180, style="arc", outline=color, width=1.6, tags=tag)
        c.create_line(*p(8, 7), *p(8, 11), **kw)
        c.create_line(*p(16, 7), *p(16, 11), **kw)
        c.create_oval(*p(10.8, 14.8), *p(13.2, 17.2), fill=color, outline="", tags=tag)
    elif kind in ("eye", "eye_off"):
        c.create_line(*p(2, 12), *p(7, 6.5), *p(12, 5), *p(17, 6.5), *p(22, 12), *p(17, 17.5), *p(12, 19),
                      *p(7, 17.5), *p(2, 12), smooth=True, **kw)
        c.create_oval(*p(9, 9), *p(15, 15), outline=color, width=1.6, tags=tag)
        if kind == "eye_off":
            c.create_line(*p(3, 3), *p(21, 21), **kw)
    elif kind == "check":
        c.create_line(*p(5, 12.5), *p(10, 17), *p(19, 7), fill=color, width=2.4, capstyle="round",
                      joinstyle="round", tags=tag)
    elif kind == "alert":
        c.create_oval(*p(3, 3), *p(21, 21), outline=color, width=2, tags=tag)
        c.create_line(*p(12, 8), *p(12, 12.5), fill=color, width=2.2, capstyle="round", tags=tag)
        c.create_oval(*p(11, 15.5), *p(13, 17.5), fill=color, outline="", tags=tag)
    elif kind == "shield":
        c.create_line(*p(12, 22), *p(12, 22), *p(5, 17), *p(4, 12), *p(4, 5), *p(4, 5), *p(12, 2), *p(12, 2),
                      *p(20, 5), *p(20, 5), *p(20, 12), *p(19, 17), *p(12, 22), *p(12, 22),
                      smooth=True, fill=color, width=1.4, joinstyle="round", tags=tag)


class Field(tk.Canvas):
    """A rounded dark input with an icon on the right; .entry is the tk.Entry.
    toggle=True adds the show/hide eye on the left (passwords)."""

    H = 52
    M = 4  # room for the focus ring

    def __init__(self, parent, width=370, icon="id", show="", toggle=False, under=CARD, textvariable=None):
        super().__init__(parent, bg=under, highlightthickness=0, bd=0, width=width + 2 * self.M,
                         height=self.H + 2 * self.M)
        self.w, self.under, self.icon, self.show, self.toggle = width, under, icon, show, toggle
        self.focused = self.hover = False
        self.state = ""  # "", "valid", "invalid"
        self.indicator = ""  # "", "check", "alert"
        self.entry = tk.Entry(self, bg=INPUT, fg=TEXT, insertbackground=TEXT, relief="flat", bd=0,
                              font=(FONT, 13), justify="right", show=show, highlightthickness=0,
                              disabledbackground=INPUT, disabledforeground=TEXT2, textvariable=textvariable)
        self.create_window(self.M + width - 46, self.M + self.H / 2, window=self.entry, anchor="e",
                           width=width - 92, height=30)
        self.entry.bind("<FocusIn>", lambda e: self._set(focused=True), add="+")
        self.entry.bind("<FocusOut>", lambda e: self._set(focused=False), add="+")
        for w in (self, self.entry):
            w.bind("<Enter>", lambda e: self._set(hover=True), add="+")
            w.bind("<Leave>", lambda e: self._set(hover=False), add="+")
        self.bind("<Button-1>", self._click)
        self.draw()

    def _set(self, **kw) -> None:
        for k, v in kw.items():
            setattr(self, k, v)
        if alive(self):
            self.draw()

    def set_state(self, state: str = "", indicator: str = "") -> None:
        self._set(state=state, indicator=indicator)

    def _click(self, e) -> None:
        if self.toggle and e.x < self.M + 46:
            self.show = "" if self.show else "●"
            self.entry.config(show=self.show)
            self.draw()
        self.entry.focus_set()

    def draw(self) -> None:
        self.delete("bg", "deco")
        m, w, h = self.M, self.w, self.H
        if self.state == "invalid":
            border = mix(ERROR, INPUT, 0.75)
        elif self.focused:
            border = FOCUS
        elif self.state == "valid":
            border = mix(SUCCESS, INPUT, 0.65)
        elif self.hover:
            border = INPUT_HOVER
        else:
            border = INPUT_BORDER
        if self.focused or self.state == "invalid":
            ring = mix(ERROR if self.state == "invalid" else FOCUS, self.under, 0.16)
            round_rect(self, 1, 1, w + 2 * m - 1, h + 2 * m - 1, 17, fill=ring, outline="", tags="bg")
        round_rect(self, m, m, m + w, m + h, 14, fill=INPUT, outline=border, width=1.5, tags="bg")
        _icon(self, self.icon, m + w - 35, m + h / 2 - 10, FOCUS if self.focused else TEXT2, "deco")
        if self.toggle:
            _icon(self, "eye_off" if not self.show else "eye", m + 14, m + h / 2 - 10, TEXT2, "deco")
        elif self.indicator:
            _icon(self, self.indicator, m + 14, m + h / 2 - 10, SUCCESS if self.indicator == "check" else ERROR,
                  "deco")
        self.tag_lower("bg")


def _gradient_rounded(c: tk.Canvas, x1, y1, x2, y2, r, c1, c2, tag) -> None:
    """A left→right gradient filling a rounded rectangle (one vertical line per pixel)."""
    w = x2 - x1
    for i in range(int(w)):
        x = x1 + i
        d = min(i, w - 1 - i)
        dy = r - math.sqrt(max(0.0, r * r - (r - d) ** 2)) if d < r else 0
        c.create_line(x, y1 + dy, x, y2 - dy + 1, fill=_lerp(c1, c2, i / max(1, w - 1)), tags=tag)


class GradientButton(tk.Canvas):
    """The main button: cyan→emerald, dark bold text; set_loading() shows a spinner."""

    def __init__(self, parent, text, command, width=370, height=54, under=CARD, icon="enter", font_size=13):
        super().__init__(parent, bg=under, highlightthickness=0, bd=0, width=width, height=height, cursor="hand2")
        self.text, self.command, self.w, self.h, self.under, self.icon = text, command, width, height, under, icon
        self.font = (FONT, font_size, "bold")
        self.enabled, self.hover, self.loading, self.angle = True, False, False, 0
        self.bind("<Enter>", lambda e: self._set(hover=True))
        self.bind("<Leave>", lambda e: self._set(hover=False))
        self.bind("<ButtonRelease-1>", self._click)
        self.draw()

    def _set(self, **kw) -> None:
        for k, v in kw.items():
            setattr(self, k, v)
        if alive(self):
            self.draw()

    def set_enabled(self, on: bool) -> None:
        self._set(enabled=on)
        self.config(cursor="hand2" if on else "arrow")

    def set_text(self, text: str) -> None:
        self._set(text=text)

    def set_loading(self, on: bool, text: str | None = None) -> None:
        if text is not None:
            self.text = text
        was = self.loading
        self._set(loading=on)
        if on and not was:
            self.after(30, self._spin)

    def _spin(self) -> None:
        if not self.loading or not alive(self):
            return
        self.angle = (self.angle - 24) % 360
        self.delete("spin")
        self._draw_spinner()
        self.after(30, self._spin)

    def _click(self, e) -> None:
        if self.enabled and not self.loading and 0 <= e.x <= self.w and 0 <= e.y <= self.h:
            self.command()

    def _draw_spinner(self) -> None:
        cx, cy = self.spin_x, self.h / 2
        self.create_oval(cx - 10, cy - 10, cx + 10, cy + 10, outline=mix(BTN_TEXT, EMERALD, 0.25), width=2.5,
                         tags="spin")
        self.create_arc(cx - 10, cy - 10, cx + 10, cy + 10, start=self.angle, extent=90, style="arc",
                        outline=BTN_TEXT, width=2.5, tags="spin")

    def draw(self) -> None:
        self.delete("all")
        c1, c2 = CYAN, EMERALD
        if self.hover and self.enabled and not self.loading:
            c1, c2 = mix("#FFFFFF", c1, 0.1), mix("#FFFFFF", c2, 0.1)
        if not self.enabled and not self.loading:
            c1, c2 = mix(c1, self.under, 0.45), mix(c2, self.under, 0.45)
        _gradient_rounded(self, 0, 0, self.w - 1, self.h - 1, 14, c1, c2, "bg")
        tid = self.create_text(self.w / 2, self.h / 2, text=self.text, font=self.font, fill=BTN_TEXT)
        x1, _, x2, _ = self.bbox(tid)
        tw = x2 - x1
        # RTL like the design: [spinner] text [icon] → spinner on the right, icon on the left
        if self.loading:
            self.coords(tid, self.w / 2 - 15, self.h / 2)
            self.spin_x = self.w / 2 + tw / 2 + 4
            self._draw_spinner()
        elif self.icon == "enter":
            self.coords(tid, self.w / 2 + 14, self.h / 2)
            ox, oy = self.w / 2 + 14 - tw / 2 - 30, self.h / 2 - 10
            s = 20 / 24
            p = lambda x, y: (ox + x * s, oy + y * s)
            kw = dict(fill=BTN_TEXT, width=2.2, capstyle="round", joinstyle="round")
            self.create_line(*p(15, 3), *p(19, 3), *p(21, 5), *p(21, 19), *p(19, 21), *p(15, 21), **kw)
            self.create_line(*p(10, 17), *p(5, 12), *p(10, 7), **kw)
            self.create_line(*p(5, 12), *p(17, 12), **kw)


class GhostButton(tk.Canvas):
    """The secondary button of the design (dark, thin border, cyan border on hover)."""

    def __init__(self, parent, text, command, width=0, height=48, under=CARD, font_size=11, padx=18):
        super().__init__(parent, bg=under, highlightthickness=0, bd=0, height=height, cursor="hand2")
        self.text, self.command, self.h, self.under = text, command, height, under
        self.font = (FONT, font_size, "bold")
        self.fixed_w, self.padx, self.hover, self.enabled = width, padx, False, True
        self.bind("<Enter>", lambda e: self._set(hover=True))
        self.bind("<Leave>", lambda e: self._set(hover=False))
        self.bind("<ButtonRelease-1>", self._click)
        self.bind("<Configure>", lambda e: self.draw() if e.width != getattr(self, "_drawn_w", 0) else None)
        self.draw()

    def _set(self, **kw) -> None:
        for k, v in kw.items():
            setattr(self, k, v)
        if alive(self):
            self.draw()

    def _click(self, e) -> None:
        if self.enabled and 0 <= e.x <= self.winfo_width() and 0 <= e.y <= self.h:
            self.command()

    def draw(self) -> None:
        self.delete("all")
        tid = self.create_text(0, self.h / 2, text=self.text, font=self.font, fill=TEXT, anchor="center")
        x1, _, x2, _ = self.bbox(tid)
        base = self.fixed_w or (x2 - x1) + 2 * self.padx
        if int(float(self.cget("width"))) != base:
            self.config(width=base)
        w = max(base, self.winfo_width()) if self.winfo_ismapped() else base  # wider when packed with fill="x"
        self._drawn_w = w
        round_rect(self, 1, 1, w - 2, self.h - 2, min(14, self.h / 2 - 2), tags="bg",
                   fill=GHOST_HOVER if self.hover else GHOST, outline=CYAN if self.hover else GHOST_BORDER)
        self.coords(tid, w / 2, self.h / 2)
        self.tag_raise(tid)


class PulseDot(tk.Canvas):
    """The small glowing dot that pulses (status: the station is working)."""

    def __init__(self, parent, under=CARD, color=EMERALD, size=10):
        super().__init__(parent, bg=under, highlightthickness=0, bd=0, width=size + 4, height=size + 4)
        self.color, self.under, self._dim = color, under, False
        self.halo = self.create_oval(0, 0, size + 3, size + 3, outline="", fill=mix(color, under, 0.25))
        self.dot = self.create_oval(2, 2, size + 1, size + 1, outline="", fill=color)
        self.after(1000, self._pulse)

    def _pulse(self) -> None:
        if not alive(self):
            return
        self._dim = not self._dim
        self.itemconfig(self.dot, fill=mix(self.color, self.under, 0.45) if self._dim else self.color)
        self.itemconfig(self.halo, fill=self.under if self._dim else mix(self.color, self.under, 0.25))
        self.after(1000, self._pulse)


class SuccessRing(tk.Canvas):
    """The green circle with a check mark (the session is open)."""

    def __init__(self, parent, under=CARD, size=72):
        super().__init__(parent, bg=under, highlightthickness=0, bd=0, width=size, height=size)
        self.create_oval(1, 1, size - 2, size - 2, fill=mix(EMERALD, under, 0.16), outline=EMERALD, width=2)
        s = size / 24 * 0.5
        o = size / 2 - 12 * s
        p = lambda x, y: (o + x * s, o + y * s)
        self.create_line(*p(4, 12), *p(9, 17), *p(20, 6), fill=SUCCESS, width=3, capstyle="round", joinstyle="round")


class Banner(tk.Canvas):
    """A message box in the card (error / info). Hidden when empty."""

    def __init__(self, parent, width=370, under=CARD):
        super().__init__(parent, bg=under, highlightthickness=0, bd=0, width=width, height=1)
        self.w, self.under, self.text, self.kind = width, under, "", "error"
        self.pack_args: dict = {}

    def show(self, text: str, kind: str = "error") -> None:
        self.text, self.kind = text or "", kind
        self.delete("all")
        if not self.text:
            self.pack_forget()
            return
        col = {"error": "#EF4444", "info": CYAN, "warn": AMBER, "success": EMERALD}.get(kind, CYAN)
        fg = {"error": "#FECACA", "info": "#CFFAFE", "warn": "#FDE68A", "success": "#A7F3D0"}.get(kind, TEXT)
        tid = self.create_text(self.w - 14, 12, text=self.text, font=(FONT, 10), fill=fg, anchor="ne",
                               width=self.w - 28, justify="right")
        _, _, _, y2 = self.bbox(tid)
        h = y2 + 12
        self.config(height=h)
        round_rect(self, 1, 1, self.w - 2, h - 2, 10, fill=mix(col, self.under, 0.14), outline=mix(col, self.under, 0.35),
                   tags="bg")
        self.tag_lower("bg")
        if not self.winfo_ismapped():
            self.pack(**self.pack_args)


def card_footer(parent, text: str, width: int, under=CARD, pady=(20, 12)) -> None:
    """The thin line and the small shield + text at the bottom of the card."""
    tk.Frame(parent, bg=LINE, height=1, width=width).pack(fill="x", pady=pady)
    row = tk.Frame(parent, bg=under)
    row.pack()
    tk.Label(row, text=text, font=(FONT, 9), fg=MUTED, bg=under).pack(side="right")
    c = tk.Canvas(row, bg=under, highlightthickness=0, bd=0, width=18, height=18)
    c.pack(side="right", padx=(0, 6))
    _icon(c, "shield", 1, 1, MUTED, "deco")


def israeli_id_ok(digits: str) -> bool:
    """The check digit of an Israeli ID number (9 digits)."""
    if len(digits) != 9 or not digits.isdigit():
        return False
    total = 0
    for i, ch in enumerate(digits):
        d = int(ch) * (i % 2 + 1)
        total += d - 9 if d > 9 else d
    return total % 10 == 0


LOCK_BG = "#000000"  # the lock / login screen: black, with floating bubbles over it

# soap-bubble colors (rim tints), like the Windows bubbles screen saver
BUBBLE_TINTS = (("#22D3EE", "#A855F7", "#FDE68A"), ("#34D399", "#3B82F6", "#F0ABFC"),
                ("#F472B6", "#22D3EE", "#FDE047"), ("#60A5FA", "#10B981", "#FCA5A5"),
                ("#C084FC", "#FBBF24", "#67E8F9"))


def bubble_image(d: int, tints: tuple[str, str, str]):
    """A glossy see-through bubble, d×d px, RGBA (Pillow). None without Pillow."""
    try:
        from PIL import Image, ImageDraw, ImageFilter
    except Exception:
        return None
    s = d * 2  # drawn at double size, then scaled down: smooth edges
    dist = Image.radial_gradient("L").resize((s, s), Image.BILINEAR)  # 0 in the middle, 181 at the rim

    def alpha(v):
        t = v / 181
        if t > 1:
            return 0
        a = 18 + 190 * t ** 5  # almost clear inside, a colored rim
        if t > 0.96:
            a *= (1 - t) / 0.04  # soft outer edge
        return int(a)
    mask = dist.point(alpha)
    c1, c2, c3 = (Image.new("RGB", (s, s), c) for c in tints)
    lin = Image.linear_gradient("L").resize((s, s))
    col = Image.composite(c1, c2, lin.rotate(45))
    col = Image.composite(col, c3, lin.rotate(-120).point(lambda v: min(255, v + 70)))
    img = col.convert("RGBA")
    img.putalpha(mask)
    # the white shine on the top left, and a faint one on the bottom right
    shine = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    dr = ImageDraw.Draw(shine)
    dr.ellipse((s * 0.2, s * 0.14, s * 0.5, s * 0.36), fill=(255, 255, 255, 150))
    dr.ellipse((s * 0.27, s * 0.18, s * 0.36, s * 0.25), fill=(255, 255, 255, 230))
    dr.arc((s * 0.12, s * 0.12, s * 0.88, s * 0.88), 20, 70, fill=(255, 255, 255, 90), width=max(2, s // 40))
    shine = shine.filter(ImageFilter.GaussianBlur(s * 0.02))
    img = Image.alpha_composite(img, shine)
    return img.resize((d, d), Image.LANCZOS)


class Bubbles(tk.Canvas):
    """A black full-screen background with bubbles that float and bounce off the edges.
    Without Pillow it is just black."""

    FRAME_MS = 33

    def __init__(self, parent, count=11, seed=None):
        super().__init__(parent, bg=LOCK_BG, highlightthickness=0, bd=0)
        import random
        self.rnd = random.Random(seed)
        self.count, self.items, self.images, self.started = count, [], [], False
        self.bind("<Configure>", self._start)

    def _start(self, e) -> None:
        if self.started or e.width < 50:
            return
        self.started = True
        try:
            from PIL import ImageTk
        except Exception:
            return
        w, h = e.width, e.height
        base = min(w, h)
        for i in range(self.count):
            d = int(base * self.rnd.uniform(0.07, 0.2))
            img = bubble_image(d, BUBBLE_TINTS[i % len(BUBBLE_TINTS)])
            if img is None:
                return
            ph = ImageTk.PhotoImage(img, master=self)
            self.images.append(ph)
            x, y = self.rnd.uniform(0, w - d), self.rnd.uniform(0, h - d)
            speed = self.rnd.uniform(0.6, 1.5)
            ang = self.rnd.uniform(0, 6.283)
            item = self.create_image(x, y, image=ph, anchor="nw")
            self.items.append([item, x, y, math.cos(ang) * speed, math.sin(ang) * speed, d])
        self.after(self.FRAME_MS, self._step)

    def _step(self) -> None:
        if not alive(self):
            return
        w, h = self.winfo_width(), self.winfo_height()
        for b in self.items:
            item, x, y, vx, vy, d = b
            x, y = x + vx, y + vy
            if x < 0 or x + d > w:
                vx, x = -vx, max(0, min(w - d, x))
            if y < 0 or y + d > h:
                vy, y = -vy, max(0, min(h - d, y))
            b[1:5] = x, y, vx, vy
            self.coords(item, x, y)
        self.after(self.FRAME_MS, self._step)
