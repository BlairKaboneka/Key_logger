"""Activity Logs page (Module E): history, search, date filter, delete, CSV export."""
from tkinter import messagebox

import customtkinter as ctk

from authentication import auth
from config.settings import COLORS
from database import connection as db
from gui.widgets import DataTable, PageHeader, font, primary_button
from modules import activity_logs, report_generator
from utils import validators
from utils.helpers import fmt_dt


class _LogTab(ctk.CTkFrame):
    """One tab: filter bar + table + detail box + action buttons."""

    def __init__(self, parent, kind, columns, fetch, delete_one=None, delete_all=None,
                 has_risk=False, describe=None, id_key=None):
        super().__init__(parent, fg_color="transparent")
        self.kind, self.fetch = kind, fetch
        self.delete_one, self.delete_all = delete_one, delete_all
        self.describe, self.id_key = describe, id_key
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.grid(row=0, column=0, sticky="ew", pady=(4, 8))
        self.search = ctk.CTkEntry(bar, width=240, height=34, placeholder_text="Search…",
                                   fg_color=COLORS["card"], border_color=COLORS["border"])
        self.search.pack(side="left")
        self.date_from = ctk.CTkEntry(bar, width=130, height=34, placeholder_text="From YYYY-MM-DD",
                                      fg_color=COLORS["card"], border_color=COLORS["border"])
        self.date_from.pack(side="left", padx=(8, 0))
        self.date_to = ctk.CTkEntry(bar, width=130, height=34, placeholder_text="To YYYY-MM-DD",
                                    fg_color=COLORS["card"], border_color=COLORS["border"])
        self.date_to.pack(side="left", padx=(8, 0))
        self.risk = ctk.CTkOptionMenu(bar, values=["All", "Low", "Medium", "High"], width=100, height=34,
                                      fg_color=COLORS["card"], button_color=COLORS["accent_dark"],
                                      dropdown_fg_color=COLORS["card"])
        if has_risk:
            self.risk.pack(side="left", padx=(8, 0))
        primary_button(bar, "Search", self.load, width=80).pack(side="left", padx=(8, 0))
        primary_button(bar, "Reset", self.reset, width=70, color=COLORS["border"]).pack(side="left", padx=(8, 0))
        for entry in (self.search, self.date_from, self.date_to):
            entry.bind("<Return>", lambda _e: self.load())

        self.table = DataTable(self, columns, height=9,
                               tag_fn=(lambda r: r.get("risk_level")) if has_risk else None)
        self.table.grid(row=1, column=0, sticky="nsew")
        self.table.on_select(self._show)

        self.detail = ctk.CTkTextbox(self, height=80, fg_color=COLORS["card"], text_color=COLORS["text"],
                                     border_width=1, border_color=COLORS["border"], font=font(12), wrap="word",
                                     state="disabled")
        self.detail.grid(row=2, column=0, sticky="ew", pady=(8, 8))

        actions = ctk.CTkFrame(self, fg_color="transparent")
        actions.grid(row=3, column=0, sticky="ew")
        self.count = ctk.CTkLabel(actions, text="", font=font(12), text_color=COLORS["muted"])
        self.count.pack(side="left")
        primary_button(actions, "⭳  Export CSV", self.export, width=130).pack(side="right")
        if delete_all:
            primary_button(actions, "Delete ALL", self.remove_all, width=100, color="#7a1f1f").pack(side="right", padx=8)
        if delete_one:
            primary_button(actions, "Delete selected", self.remove_selected, width=130,
                           color="#a32a2a").pack(side="right", padx=(8, 0))

    # ------------------------------------------------------------------ filters
    def _filters(self):
        for entry in (self.date_from, self.date_to):
            ok, message = validators.validate_date(entry.get())
            if not ok:
                messagebox.showwarning("Invalid date", message)
                return None
        start, end = self.date_from.get().strip(), self.date_to.get().strip()
        if start and end and start > end:
            messagebox.showwarning("Invalid range", "'From' date must not be after 'To' date.")
            return None
        return self.search.get().strip(), start, end

    def load(self):
        filters = self._filters()
        if filters is None:
            return
        try:
            rows = self.fetch(*filters, self.risk.get())
        except db.DatabaseError as exc:
            messagebox.showerror("Database error", str(exc))
            return
        self.table.load(rows)
        self.count.configure(text=f"{self.table.count()} record(s)")
        self._write_detail("")

    def reset(self):
        for entry in (self.search, self.date_from, self.date_to):
            entry.delete(0, "end")
        self.risk.set("All")
        self.load()

    # ------------------------------------------------------------------ details
    def _write_detail(self, text):
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", text)
        self.detail.configure(state="disabled")

    def _show(self, row):
        if row and self.describe:
            self._write_detail(self.describe(row))

    # ------------------------------------------------------------------ actions
    def remove_selected(self):
        row = self.table.selected_row()
        if not row:
            messagebox.showinfo("Nothing selected", "Select a record first.")
            return
        if not messagebox.askyesno("Delete record", "Delete the selected record permanently?"):
            return
        try:
            self.delete_one(row[self.id_key])
        except (auth.AuthError, db.DatabaseError) as exc:
            messagebox.showerror("Delete failed", str(exc))
            return
        self.load()

    def remove_all(self):
        if not messagebox.askyesno("Delete ALL demonstration records",
                                   "This permanently deletes EVERY simulation session and its stored text.\n\n"
                                   "Detection logs and security events are kept. Continue?"):
            return
        try:
            self.delete_all()
        except (auth.AuthError, db.DatabaseError) as exc:
            messagebox.showerror("Delete failed", str(exc))
            return
        self.load()

    def export(self):
        filters = self._filters()
        if filters is None:
            return
        try:
            path, count = report_generator.generate_csv_report(self.kind, *filters)
        except (db.DatabaseError, OSError) as exc:
            messagebox.showerror("Export failed", str(exc))
            return
        db.log_event("REPORT_EXPORTED", f"{self.kind} CSV exported ({count} rows) to {path.name}.")
        messagebox.showinfo("Export complete", f"{count} record(s) exported to:\n{path}")


class LogsView(ctk.CTkFrame):
    def __init__(self, parent, app):
        super().__init__(parent, fg_color="transparent")
        self.app = app
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        PageHeader(self, "Activity Logs",
                   "Simulation history, detection history and security events. Search, filter by date, "
                   "export to CSV, and (administrators) delete demonstration records."
                   ).grid(row=0, column=0, sticky="w", pady=(0, 6))

        self.tabs = ctk.CTkTabview(self, fg_color=COLORS["bg"], segmented_button_fg_color=COLORS["card"],
                                   segmented_button_selected_color=COLORS["accent_dark"],
                                   segmented_button_unselected_color=COLORS["card"])
        self.tabs.grid(row=1, column=0, sticky="nsew")

        self.sim = _LogTab(
            self.tabs.add("Simulation History"), "simulation",
            [("session_id", "ID", 50), ("administrator", "Administrator", 110), ("start_time", "Started", 150),
             ("end_time", "Stopped", 150), ("total_keystrokes", "Keystrokes", 80),
             ("demonstration_input", "Demonstration input", 380)],
            lambda s, a, b, _r: activity_logs.simulation_history(s, a, b),
            delete_one=activity_logs.delete_simulation_session,
            delete_all=activity_logs.delete_all_demonstration_records, id_key="session_id",
            describe=lambda r: (f"Session {r['session_id']} by {r['administrator']}\n"
                                f"{fmt_dt(r['start_time'])}  →  {fmt_dt(r['end_time'])}   "
                                f"({r['total_keystrokes']} keystrokes)\n{r['demonstration_input']}"))
        self.det = _LogTab(
            self.tabs.add("Detection History"), "detection",
            [("detection_id", "ID", 50), ("detection_time", "Detected", 150), ("process_id", "PID", 60),
             ("process_name", "Process", 150), ("risk_level", "Risk", 70),
             ("detection_reason", "Reason", 400)],
            lambda s, a, b, r: activity_logs.detection_history(s, a, b, r),
            delete_one=activity_logs.delete_detection, has_risk=True, id_key="detection_id",
            describe=lambda r: (f"{r['process_name']} (PID {r['process_id']}) - {r['risk_level']} risk - "
                                f"{fmt_dt(r['detection_time'])}\n{r['detection_reason']}"))
        self.evt = _LogTab(
            self.tabs.add("Security Events"), "events",
            [("event_id", "ID", 50), ("event_timestamp", "Time", 160), ("event_type", "Event", 190),
             ("description", "Description", 520)],
            lambda s, a, b, _r: activity_logs.event_history(s, a, b),
            describe=lambda r: f"{fmt_dt(r['event_timestamp'])}  ·  {r['event_type']}\n{r['description']}")
        for tab in (self.sim, self.det, self.evt):
            tab.pack(fill="both", expand=True)

    def on_show(self):
        for tab in (self.sim, self.det, self.evt):
            tab.load()

    def on_hide(self):
        pass
