"""Security dashboard (Module D): statistics cards, charts, status, latest events."""
from datetime import date, timedelta

import customtkinter as ctk

from authentication import auth
from config.settings import COLORS
from database import connection as db
from gui.widgets import BarChart, DataTable, PageHeader, StatCard, font, risk_color, run_async
from modules import activity_logs


class StatusTile(ctk.CTkFrame):
    """A wide tile with a coloured status dot, a headline and a detail line."""

    def __init__(self, parent, title):
        super().__init__(parent, fg_color=COLORS["card"], corner_radius=12,
                         border_width=1, border_color=COLORS["border"])
        ctk.CTkLabel(self, text=title, font=font(12), text_color=COLORS["muted"]).pack(anchor="w", padx=16, pady=(10, 0))
        row = ctk.CTkFrame(self, fg_color="transparent")
        row.pack(anchor="w", padx=16, pady=(0, 2))
        self.dot = ctk.CTkLabel(row, text="●", font=font(18), text_color=COLORS["muted"])
        self.dot.pack(side="left")
        self.headline = ctk.CTkLabel(row, text="…", font=font(18, "bold"), text_color=COLORS["text"])
        self.headline.pack(side="left", padx=(6, 0))
        self.detail = ctk.CTkLabel(self, text="", font=font(12), text_color=COLORS["muted"])
        self.detail.pack(anchor="w", padx=16, pady=(0, 10))

    def set(self, headline, detail, color):
        self.dot.configure(text_color=color)
        self.headline.configure(text=headline)
        self.detail.configure(text=detail)


class DashboardView(ctk.CTkFrame):
    REFRESH_MS = 4000

    def __init__(self, parent, app):
        super().__init__(parent, fg_color="transparent")
        self.app = app
        self._visible = False
        self._busy = False
        self.grid_columnconfigure((0, 1, 2, 3), weight=1, uniform="col")
        self.grid_rowconfigure(4, weight=1)

        PageHeader(self, "Security Dashboard",
                   "Live overview of the simulation sessions and detection scans stored in PostgreSQL."
                   ).grid(row=0, column=0, columnspan=4, sticky="w", pady=(0, 12))

        self.app_tile = StatusTile(self, "Application status")
        self.app_tile.grid(row=1, column=0, columnspan=2, sticky="nsew", padx=(0, 8), pady=(0, 10))
        self.sim_tile = StatusTile(self, "Simulation status")
        self.sim_tile.grid(row=1, column=2, columnspan=2, sticky="nsew", padx=(8, 0), pady=(0, 10))

        self.cards = {
            "sessions": StatCard(self, "Simulation sessions", "0", COLORS["accent"]),
            "keystrokes": StatCard(self, "Demonstration keystrokes", "0", COLORS["accent_dark"]),
            "inspected": StatCard(self, "Processes inspected", "0", COLORS["low"]),
            "indicators": StatCard(self, "Suspicious indicators", "0", COLORS["medium"]),
        }
        for i, card in enumerate(self.cards.values()):
            card.grid(row=2, column=i, sticky="nsew", padx=(0 if i == 0 else 8, 0 if i == 3 else 8), pady=(0, 10))

        self.chart_keys = BarChart(self, "Demonstration keystrokes - last 7 days")
        self.chart_keys.grid(row=3, column=0, columnspan=2, sticky="nsew", padx=(0, 8), pady=(0, 10))
        self.chart_risk = BarChart(self, "Suspicious indicators by risk level")
        self.chart_risk.grid(row=3, column=2, columnspan=2, sticky="nsew", padx=(8, 0), pady=(0, 10))

        self.events = DataTable(self, [("event_timestamp", "Time", 160),
                                       ("event_type", "Latest security events", 190),
                                       ("description", "Description", 620)], height=6)
        self.events.grid(row=4, column=0, columnspan=4, sticky="nsew")

    # ---------------------------------------------------------------- lifecycle
    def on_show(self):
        self._visible = True
        self.refresh()

    def on_hide(self):
        self._visible = False

    # ------------------------------------------------------------------ refresh
    def refresh(self):
        if self._busy or not self._visible:
            return
        self._busy = True

        def load():
            return activity_logs.dashboard_stats(), activity_logs.latest_events(8), db.check_connection()

        run_async(self, load, self._loaded)

    def _loaded(self, result, error):
        self._busy = False
        if self._visible:
            self.after(self.REFRESH_MS, self.refresh)
        self._update_simulation_tile()
        if error is not None:
            self.app_tile.set("DATABASE OFFLINE", "Start PostgreSQL and check the .env file.", COLORS["high"])
            return
        stats, events, (_ok, version) = result
        user = auth.session.username or "-"
        self.app_tile.set("ONLINE", f"Signed in as {user}  ·  {' '.join(str(version).split()[:2])}", COLORS["low"])
        self.cards["sessions"].set(stats["sessions"])
        self.cards["keystrokes"].set(stats["keystrokes"])
        self.cards["inspected"].set(stats["processes_inspected"])
        self.cards["indicators"].set(stats["indicators"])

        per_day = {row["day"]: row["keystrokes"] for row in stats["per_day"]}
        days = [date.today() - timedelta(days=n) for n in range(6, -1, -1)]
        self.chart_keys.set_data([d.strftime("%a %d") for d in days],
                                 [int(per_day.get(d, 0)) for d in days])
        levels = ("Low", "Medium", "High")
        self.chart_risk.set_data(levels, [stats["by_risk"][lv] for lv in levels],
                                 [risk_color(lv) for lv in levels])
        self.events.load(events)

    def _update_simulation_tile(self):
        engine = self.app.simulator
        if engine.running:
            self.sim_tile.set("RUNNING", f"Session {engine.session_id}  ·  {engine.keystroke_count} keystrokes recorded",
                              COLORS["low"])
        else:
            self.sim_tile.set("IDLE", "No simulation is running. Open 'Keylogger Simulator' to start one.",
                              COLORS["muted"])
