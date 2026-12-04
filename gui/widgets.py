"""Shared GUI building blocks: theme, stat cards, tables, charts.

(This file is an addition to the suggested folder structure. It keeps the
view files short by holding everything they share.)
"""
import threading
import tkinter as tk
from tkinter import ttk

import customtkinter as ctk

from config.settings import COLORS
from utils.helpers import fmt_dt, truncate

FONT = "Segoe UI"


def font(size=13, weight="normal"):
    return ctk.CTkFont(family=FONT, size=size, weight=weight)


def risk_color(level):
    return {"Low": COLORS["low"], "Medium": COLORS["medium"], "High": COLORS["high"]}.get(
        level, COLORS["muted"])


def apply_theme():
    ctk.set_appearance_mode("dark")
    ctk.set_default_color_theme("blue")


def style_treeview():
    """Dark ttk.Treeview style (ttk widgets are not themed by CustomTkinter)."""
    style = ttk.Style()
    style.theme_use("clam")
    style.configure("Dark.Treeview", background=COLORS["card"], fieldbackground=COLORS["card"],
                    foreground=COLORS["text"], rowheight=28, borderwidth=0, font=(FONT, 10),
                    bordercolor=COLORS["card"], lightcolor=COLORS["card"], darkcolor=COLORS["card"])
    style.layout("Dark.Treeview", [("Treeview.treearea", {"sticky": "nswe"})])  # no focus border
    style.configure("Dark.Treeview.Heading", background=COLORS["border"], foreground=COLORS["text"],
                    relief="flat", font=(FONT, 10, "bold"))
    style.map("Dark.Treeview", background=[("selected", COLORS["accent_dark"])],
              foreground=[("selected", "#ffffff")])
    style.map("Dark.Treeview.Heading", background=[("active", COLORS["accent_dark"])])
    for name in ("Dark.Vertical.TScrollbar", "Vertical.TScrollbar"):
        style.configure(name, background=COLORS["border"], troughcolor=COLORS["card"],
                        bordercolor=COLORS["card"], lightcolor=COLORS["border"],
                        darkcolor=COLORS["border"], arrowcolor=COLORS["text"])
        style.map(name, background=[("active", COLORS["accent_dark"])])


class PageHeader(ctk.CTkFrame):
    def __init__(self, parent, title, subtitle=""):
        super().__init__(parent, fg_color="transparent")
        ctk.CTkLabel(self, text=title, font=font(24, "bold"), text_color=COLORS["text"]).pack(anchor="w")
        if subtitle:
            ctk.CTkLabel(self, text=subtitle, font=font(12), text_color=COLORS["muted"],
                         wraplength=900, justify="left").pack(anchor="w", pady=(2, 0))


class StatCard(ctk.CTkFrame):
    """Rounded card with a small title, a large value and a coloured accent bar."""

    def __init__(self, parent, title, value="0", color=None):
        # CTkFrame asks for 200 px of height by default; fix it to a compact card.
        super().__init__(parent, fg_color=COLORS["card"], corner_radius=12, height=84,
                         border_width=1, border_color=COLORS["border"])
        self.pack_propagate(False)
        accent = color or COLORS["accent"]
        ctk.CTkFrame(self, width=5, fg_color=accent, corner_radius=3).pack(side="left", fill="y", padx=(8, 0), pady=10)
        body = ctk.CTkFrame(self, fg_color="transparent")
        body.pack(side="left", fill="both", expand=True, padx=12, pady=10)
        ctk.CTkLabel(body, text=title, font=font(12), text_color=COLORS["muted"]).pack(anchor="w")
        self.value_label = ctk.CTkLabel(body, text=str(value), font=font(26, "bold"), text_color=accent)
        self.value_label.pack(anchor="w")

    def set(self, value, color=None):
        self.value_label.configure(text=str(value))
        if color:
            self.value_label.configure(text_color=color)


class DataTable(ctk.CTkFrame):
    """Scrollable, sortable table built on ttk.Treeview.

    columns: list of (key, heading, width_in_pixels)
    """

    def __init__(self, parent, columns, height=10, tag_fn=None):
        super().__init__(parent, fg_color=COLORS["card"], corner_radius=10,
                         border_width=1, border_color=COLORS["border"])
        self.columns = columns
        self.tag_fn = tag_fn
        self._rows = {}
        self._sort_reverse = {}
        keys = [c[0] for c in columns]
        self.tree = ttk.Treeview(self, columns=keys, show="headings", height=height,
                                 style="Dark.Treeview", selectmode="browse")
        for key, heading, width in columns:
            self.tree.heading(key, text=heading, command=lambda k=key: self._sort_by(k))
            self.tree.column(key, width=width, minwidth=60, anchor="w", stretch=True)
        bar = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview,
                            style="Dark.Vertical.TScrollbar")
        self.tree.configure(yscrollcommand=bar.set)
        self.tree.grid(row=0, column=0, sticky="nsew", padx=(6, 0), pady=6)
        bar.grid(row=0, column=1, sticky="ns", pady=6, padx=(0, 4))
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=1)
        for level in ("Low", "Medium", "High"):
            self.tree.tag_configure(level, foreground=risk_color(level))

    def load(self, rows):
        self.tree.delete(*self.tree.get_children())
        self._rows = {}
        for row in rows:
            values = [truncate(fmt_dt(row.get(k)), 90) for k, _, _ in self.columns]
            tags = (self.tag_fn(row),) if self.tag_fn and self.tag_fn(row) else ()
            iid = self.tree.insert("", "end", values=values, tags=tags)
            self._rows[iid] = row

    def selected_row(self):
        sel = self.tree.selection()
        return self._rows.get(sel[0]) if sel else None

    def on_select(self, callback):
        self.tree.bind("<<TreeviewSelect>>", lambda _e: callback(self.selected_row()))

    def count(self):
        return len(self._rows)

    def _sort_by(self, key):
        reverse = self._sort_reverse.get(key, False)

        def sort_key(iid):
            value = self.tree.set(iid, key)
            try:
                return (0, float(value))
            except ValueError:
                return (1, value.lower())

        items = sorted(self._rows, key=sort_key, reverse=reverse)
        for index, iid in enumerate(items):
            self.tree.move(iid, "", index)
        self._sort_reverse[key] = not reverse


class BarChart(tk.Canvas):
    """Minimal bar chart drawn on a Canvas (no matplotlib needed)."""

    def __init__(self, parent, title="", height=210):
        super().__init__(parent, bg=COLORS["card"], highlightthickness=0, height=height)
        self.title = title
        self.labels, self.values, self.colors = [], [], []
        self.bind("<Configure>", lambda _e: self.redraw())

    def set_data(self, labels, values, colors=None):
        self.labels, self.values = list(labels), list(values)
        self.colors = list(colors) if colors else [COLORS["accent"]] * len(self.values)
        self.redraw()

    def redraw(self):
        self.delete("all")
        w, h = self.winfo_width(), self.winfo_height()
        if w < 50 or h < 50:
            return
        self.create_text(14, 14, text=self.title, anchor="w", fill=COLORS["text"],
                         font=(FONT, 11, "bold"))
        if not self.values or max(self.values) == 0:
            self.create_text(w / 2, h / 2, text="No data yet", fill=COLORS["muted"], font=(FONT, 11))
            return
        left, right, top, bottom = 20, 20, 40, 30
        plot_w, plot_h = w - left - right, h - top - bottom
        n = len(self.values)
        slot = plot_w / n
        bar_w = min(60, slot * 0.6)
        peak = max(self.values)
        self.create_line(left, h - bottom, w - right, h - bottom, fill=COLORS["border"])
        for i, (label, value) in enumerate(zip(self.labels, self.values)):
            x_mid = left + slot * i + slot / 2
            bar_h = (value / peak) * plot_h
            self.create_rectangle(x_mid - bar_w / 2, h - bottom - bar_h, x_mid + bar_w / 2,
                                  h - bottom, fill=self.colors[i], outline="")
            self.create_text(x_mid, h - bottom - bar_h - 10, text=str(value), fill=COLORS["text"],
                             font=(FONT, 9, "bold"))
            self.create_text(x_mid, h - bottom + 14, text=label, fill=COLORS["muted"], font=(FONT, 9))


def labeled_entry(parent, label, show=None, width=260):
    """Label above an entry; returns the entry."""
    ctk.CTkLabel(parent, text=label, font=font(12), text_color=COLORS["muted"]).pack(anchor="w", pady=(8, 2))
    entry = ctk.CTkEntry(parent, width=width, height=36, show=show, fg_color=COLORS["bg"],
                         border_color=COLORS["border"], text_color=COLORS["text"])
    entry.pack(anchor="w")
    return entry


def primary_button(parent, text, command, width=140, color=None, **kw):
    return ctk.CTkButton(parent, text=text, command=command, width=width, height=36,
                         fg_color=color or COLORS["accent_dark"], hover_color=COLORS["accent"],
                         font=font(13, "bold"), corner_radius=8, **kw)


def run_async(widget, func, on_done, poll_ms=80):
    """Run ``func`` in a worker thread so the window never freezes (e.g. when the
    database is down or a process scan is slow). ``on_done(value, error)`` is
    always called on the Tk main thread, because Tkinter is not thread-safe."""
    box = {}

    def worker():
        try:
            box["value"] = func()
        except Exception as exc:  # noqa: BLE001 - forwarded to on_done
            box["error"] = exc

    threading.Thread(target=worker, daemon=True).start()

    def poll():
        try:
            if not widget.winfo_exists():
                return
        except tk.TclError:
            return
        if "value" in box or "error" in box:
            on_done(box.get("value"), box.get("error"))
        else:
            widget.after(poll_ms, poll)

    widget.after(poll_ms, poll)
