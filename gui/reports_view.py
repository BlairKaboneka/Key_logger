"""Security Reports page: preview a summary, export CSV / TXT reports, open saved files."""
from datetime import datetime
from tkinter import messagebox

import customtkinter as ctk

from config import settings
from config.settings import COLORS
from database import connection as db
from gui.widgets import DataTable, PageHeader, font, primary_button
from modules import report_generator
from utils import validators
from utils.helpers import open_path

SUMMARY = "Security summary (TXT)"


class ReportsView(ctk.CTkFrame):
    def __init__(self, parent, app):
        super().__init__(parent, fg_color="transparent")
        self.app = app
        self.grid_columnconfigure((0, 1), weight=1, uniform="c")
        self.grid_rowconfigure(1, weight=1)
        PageHeader(self, "Security Reports",
                   "Generate reports from the PostgreSQL records. Files are saved in the project's "
                   "'reports' folder."
                   ).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 10))

        # ---- left: generator + preview
        left = ctk.CTkFrame(self, fg_color=COLORS["card"], corner_radius=12,
                            border_width=1, border_color=COLORS["border"])
        left.grid(row=1, column=0, sticky="nsew", padx=(0, 8))
        left.grid_columnconfigure(0, weight=1)
        left.grid_rowconfigure(3, weight=1)
        ctk.CTkLabel(left, text="Generate a report", font=font(14, "bold"),
                     text_color=COLORS["accent"]).grid(row=0, column=0, sticky="w", padx=14, pady=(12, 6))

        form = ctk.CTkFrame(left, fg_color="transparent")
        form.grid(row=1, column=0, sticky="ew", padx=14)
        self.kind = ctk.CTkOptionMenu(form, values=list(report_generator.REPORT_TYPES) + [SUMMARY], width=220,
                                      fg_color=COLORS["bg"], button_color=COLORS["accent_dark"],
                                      dropdown_fg_color=COLORS["card"])
        self.kind.pack(side="left")
        self.date_from = ctk.CTkEntry(form, width=120, placeholder_text="From YYYY-MM-DD",
                                      fg_color=COLORS["bg"], border_color=COLORS["border"])
        self.date_from.pack(side="left", padx=(8, 0))
        self.date_to = ctk.CTkEntry(form, width=120, placeholder_text="To YYYY-MM-DD",
                                    fg_color=COLORS["bg"], border_color=COLORS["border"])
        self.date_to.pack(side="left", padx=(8, 0))
        primary_button(left, "Generate report", self.generate, width=160).grid(
            row=2, column=0, sticky="w", padx=14, pady=10)

        self.preview = ctk.CTkTextbox(left, fg_color=COLORS["bg"], text_color=COLORS["text"], wrap="none",
                                      border_width=1, border_color=COLORS["border"],
                                      font=ctk.CTkFont(family="Consolas", size=12), state="disabled")
        self.preview.grid(row=3, column=0, sticky="nsew", padx=14, pady=(0, 14))

        # ---- right: saved files
        right = ctk.CTkFrame(self, fg_color=COLORS["card"], corner_radius=12,
                             border_width=1, border_color=COLORS["border"])
        right.grid(row=1, column=1, sticky="nsew", padx=(8, 0))
        right.grid_columnconfigure(0, weight=1)
        right.grid_rowconfigure(1, weight=1)
        ctk.CTkLabel(right, text="Saved reports", font=font(14, "bold"),
                     text_color=COLORS["accent"]).grid(row=0, column=0, sticky="w", padx=14, pady=(12, 6))
        self.files = DataTable(right, [("name", "File", 270), ("size", "Size", 70), ("modified", "Created", 140)])
        self.files.grid(row=1, column=0, sticky="nsew", padx=14)
        buttons = ctk.CTkFrame(right, fg_color="transparent")
        buttons.grid(row=2, column=0, sticky="w", padx=14, pady=12)
        primary_button(buttons, "Open selected", self.open_selected, width=130).pack(side="left")
        primary_button(buttons, "Open folder", lambda: open_path(settings.REPORTS_DIR), width=120,
                       color=COLORS["border"]).pack(side="left", padx=8)

    # --------------------------------------------------------------- lifecycle
    def on_show(self):
        self._refresh_files()
        self._refresh_preview()

    def on_hide(self):
        pass

    # ----------------------------------------------------------------- helpers
    def _write_preview(self, text):
        self.preview.configure(state="normal")
        self.preview.delete("1.0", "end")
        self.preview.insert("1.0", text)
        self.preview.configure(state="disabled")

    def _refresh_preview(self):
        try:
            self._write_preview(report_generator.build_summary_text())
        except db.DatabaseError as exc:
            self._write_preview(f"Database unavailable:\n{exc}")

    def _refresh_files(self):
        rows = []
        for path in sorted(settings.REPORTS_DIR.glob("*"), key=lambda p: p.stat().st_mtime, reverse=True):
            if path.suffix.lower() in (".csv", ".txt"):
                stat = path.stat()
                rows.append({"name": path.name, "size": f"{stat.st_size / 1024:.1f} KB",
                             "modified": datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S")})
        self.files.load(rows)

    # ----------------------------------------------------------------- actions
    def generate(self):
        choice = self.kind.get()
        try:
            if choice == SUMMARY:
                path = report_generator.save_summary_report()
                count = "summary"
            else:
                start, end = self.date_from.get().strip(), self.date_to.get().strip()
                for value in (start, end):
                    ok, message = validators.validate_date(value)
                    if not ok:
                        messagebox.showwarning("Invalid date", message)
                        return
                path, count = report_generator.generate_csv_report(
                    report_generator.REPORT_TYPES[choice], "", start, end)
        except (db.DatabaseError, OSError) as exc:
            messagebox.showerror("Report failed", str(exc))
            return
        db.log_event("REPORT_EXPORTED", f"{choice} saved as {path.name}.")
        self._refresh_files()
        messagebox.showinfo("Report created", f"Saved to:\n{path}")

    def open_selected(self):
        row = self.files.selected_row()
        if not row:
            messagebox.showinfo("Nothing selected", "Select a report file first.")
            return
        if not open_path(settings.REPORTS_DIR / row["name"]):
            messagebox.showwarning("Cannot open", "Open the 'reports' folder manually to view the file.")
