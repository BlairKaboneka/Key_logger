"""Process Monitor page: a read-only, searchable list of running processes."""
import customtkinter as ctk

from config.settings import COLORS
from gui.widgets import DataTable, PageHeader, font, primary_button, run_async
from modules import detector, process_monitor


class ProcessView(ctk.CTkFrame):
    REFRESH_MS = 5000

    def __init__(self, parent, app):
        super().__init__(parent, fg_color="transparent")
        self.app = app
        self._all = []
        self._visible = False
        self._loading = False
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        PageHeader(self, "Process Monitor",
                   "Read-only view of the running processes (name, PID, owner, memory, start time). "
                   "The Risk column applies the same offline indicators as the detector."
                   ).grid(row=0, column=0, sticky="w", pady=(0, 10))

        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        self.search = ctk.CTkEntry(bar, width=300, height=36, placeholder_text="Search by name, PID or path…",
                                   fg_color=COLORS["card"], border_color=COLORS["border"])
        self.search.pack(side="left")
        self.search.bind("<KeyRelease>", lambda _e: self._apply_filter())
        primary_button(bar, "⟳  Refresh", self.load, width=110).pack(side="left", padx=10)
        self.auto_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(bar, text="Auto-refresh (5 s)", variable=self.auto_var, command=self._schedule,
                        font=font(12), text_color=COLORS["muted"], fg_color=COLORS["accent_dark"],
                        border_color=COLORS["border"]).pack(side="left")
        self.count = ctk.CTkLabel(bar, text="", font=font(12), text_color=COLORS["muted"])
        self.count.pack(side="right")

        split = ctk.CTkFrame(self, fg_color="transparent")
        split.grid(row=2, column=0, sticky="nsew")
        split.grid_columnconfigure(0, weight=1)
        split.grid_rowconfigure(0, weight=3)
        split.grid_rowconfigure(1, weight=1)

        self.table = DataTable(split, [("pid", "PID", 70), ("name", "Process name", 200),
                                       ("username", "User", 170), ("memory_mb", "Memory (MB)", 90),
                                       ("started", "Started", 150), ("status", "Status", 80),
                                       ("risk", "Risk", 70)], tag_fn=lambda r: r["risk"])
        self.table.grid(row=0, column=0, sticky="nsew", pady=(0, 8))
        self.table.on_select(self._show_details)

        self.details = ctk.CTkTextbox(split, height=110, fg_color=COLORS["card"], text_color=COLORS["text"],
                                      border_width=1, border_color=COLORS["border"], font=font(12), wrap="word")
        self.details.grid(row=1, column=0, sticky="nsew")
        self._set_details("Select a process to see its path, parent, and command line.")

    # --------------------------------------------------------------- lifecycle
    def on_show(self):
        self._visible = True
        self.load()
        self._schedule()

    def on_hide(self):
        self._visible = False

    def _schedule(self):
        if self.auto_var.get() and self._visible:
            self.after(self.REFRESH_MS, self._auto)

    def _auto(self):
        if self.auto_var.get() and self._visible:
            self.load()
            self._schedule()

    # ------------------------------------------------------------------ data
    def load(self):
        if self._loading:
            return
        self._loading = True
        run_async(self, self._collect, self._loaded)

    @staticmethod
    def _collect():
        rows = process_monitor.list_processes()
        for proc in rows:
            finding = detector.classify_process(proc)
            proc["risk"] = finding.risk_level if finding else "-"
            proc["finding"] = finding
        return rows

    def _loaded(self, rows, error):
        self._loading = False
        if error is not None:
            self.count.configure(text=f"Could not read processes: {error}", text_color=COLORS["high"])
            return
        self._all = rows
        self._apply_filter()

    def _apply_filter(self):
        shown = process_monitor.search_processes(self._all, self.search.get())
        self.table.load(shown)
        self.count.configure(text=f"{len(shown)} of {len(self._all)} processes", text_color=COLORS["muted"])

    def _set_details(self, text):
        self.details.configure(state="normal")
        self.details.delete("1.0", "end")
        self.details.insert("1.0", text)
        self.details.configure(state="disabled")

    def _show_details(self, row):
        if not row:
            return
        lines = [f"{row['name']}  (PID {row['pid']}, parent PID {row['ppid']})",
                 f"Path: {row['exe'] or 'not readable (protected process)'}",
                 f"Command line: {row['cmdline'] or 'not readable'}"]
        finding = row.get("finding")
        if finding:
            lines.append(f"Indicators ({finding.risk_level}): " + " | ".join(finding.reasons))
        self._set_details("\n".join(lines))
