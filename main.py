"""Application entry point.

Run from the project folder with:   python main.py

Workflow: login screen -> dashboard -> simulator -> detection -> logs/reports.
"""
from tkinter import messagebox

import customtkinter as ctk

from authentication import auth
from config.settings import APP_NAME, APP_VERSION, COLORS
from gui import widgets
from gui.dashboard import DashboardView
from gui.detection_view import DetectionView
from gui.education_view import EducationView
from gui.login import LoginView
from gui.logs_view import LogsView
from gui.process_view import ProcessView
from gui.reports_view import ReportsView
from gui.settings_view import SettingsView
from gui.simulator_view import SimulatorView
from modules.simulator import SimulationEngine

# (sidebar label, icon, page class). "Logout" has no page: it ends the session.
NAVIGATION = [
    ("Dashboard", "▦", DashboardView),
    ("Keylogger Simulator", "⌨", SimulatorView),
    ("Keylogger Detection", "⛨", DetectionView),
    ("Process Monitor", "⚙", ProcessView),
    ("Activity Logs", "☰", LogsView),
    ("Security Reports", "▤", ReportsView),
    ("Cybersecurity Education", "✎", EducationView),
    ("Settings", "⛭", SettingsView),
]
SESSION_CHECK_MS = 15000


class App(ctk.CTk):
    def __init__(self):
        widgets.apply_theme()
        super().__init__(fg_color=COLORS["bg"])
        self.title(f"{APP_NAME}  v{APP_VERSION}")
        self.geometry("1280x780")
        self.minsize(960, 600)
        widgets.style_treeview()

        self.simulator = SimulationEngine()      # shared so the dashboard can show its status
        self.login_view = self.shell = self.content = None
        self.pages, self.nav_buttons, self.current = {}, {}, None

        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=1)
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        # MOUSE-only activity bindings that refresh the idle-timeout clock. The
        # application deliberately has NO app-wide keyboard binding: the demo
        # text box in the simulator is the only widget that handles key events.
        for sequence in ("<Button-1>", "<Motion>", "<MouseWheel>"):
            self.bind_all(sequence, self._touch, add="+")

        self._fit_to_screen()
        self.show_login()
        self.after(SESSION_CHECK_MS, self._watch_session)

    def _fit_to_screen(self):
        """Start maximised so the window never extends below the taskbar."""
        try:
            self.state("zoomed")                       # Windows
            return
        except Exception:                              # noqa: BLE001 - other platforms
            pass
        try:
            scale = ctk.ScalingTracker.get_window_scaling(self)
        except Exception:                              # noqa: BLE001
            scale = 1.0
        width = min(1280, int(self.winfo_screenwidth() / scale) - 40)
        height = min(780, int(self.winfo_screenheight() / scale) - 100)
        self.geometry(f"{width}x{height}")

    # ------------------------------------------------------------ screens
    def show_login(self):
        if self.shell is not None:
            self.shell.destroy()
        self.shell = self.content = None
        self.pages, self.nav_buttons, self.current = {}, {}, None
        self.simulator.reset()
        self.login_view = LoginView(self, on_success=self.show_main)
        self.login_view.grid(row=0, column=0, sticky="nsew")

    def show_main(self):
        self.login_view.destroy()
        self.login_view = None
        self.shell = ctk.CTkFrame(self, fg_color=COLORS["bg"])
        self.shell.grid(row=0, column=0, sticky="nsew")
        self.shell.grid_columnconfigure(1, weight=1)
        self.shell.grid_rowconfigure(0, weight=1)
        self._build_sidebar()
        self.content = ctk.CTkFrame(self.shell, fg_color="transparent")
        self.content.grid(row=0, column=1, sticky="nsew", padx=20, pady=18)
        self.content.grid_columnconfigure(0, weight=1)
        self.content.grid_rowconfigure(0, weight=1)
        self.navigate("Dashboard")

    def _build_sidebar(self):
        bar = ctk.CTkFrame(self.shell, width=250, fg_color=COLORS["sidebar"], corner_radius=0)
        bar.grid(row=0, column=0, sticky="nsew")
        bar.grid_propagate(False)
        ctk.CTkLabel(bar, text="⛨  KeyGuard", font=widgets.font(22, "bold"),
                     text_color=COLORS["accent"]).pack(anchor="w", padx=20, pady=(22, 0))
        ctk.CTkLabel(bar, text="Security Lab", font=widgets.font(12),
                     text_color=COLORS["muted"]).pack(anchor="w", padx=22, pady=(0, 18))
        for title, icon, _page in NAVIGATION:
            button = ctk.CTkButton(bar, text=f"  {icon}   {title}", anchor="w", height=40,
                                   font=widgets.font(13), corner_radius=8, fg_color="transparent",
                                   hover_color=COLORS["card_hover"], text_color=COLORS["text"],
                                   command=lambda t=title: self.navigate(t))
            button.pack(fill="x", padx=12, pady=2)
            self.nav_buttons[title] = button
        ctk.CTkLabel(bar, text=f"Signed in: {auth.session.username}", font=widgets.font(11),
                     text_color=COLORS["muted"]).pack(side="bottom", anchor="w", padx=20, pady=(0, 16))
        ctk.CTkButton(bar, text="  ⏻   Logout", anchor="w", height=40, font=widgets.font(13),
                      corner_radius=8, fg_color="#5a1a1f", hover_color="#7a2229",
                      text_color=COLORS["text"], command=self.logout).pack(
            side="bottom", fill="x", padx=12, pady=(0, 8))

    # --------------------------------------------------------- navigation
    def navigate(self, title):
        if not auth.session.is_authenticated:
            self._session_expired()
            return
        if self.current in self.pages:
            self.pages[self.current].grid_remove()
            self.pages[self.current].on_hide()
        if title not in self.pages:
            page_class = next(cls for name, _i, cls in NAVIGATION if name == title)
            page = page_class(self.content, self)
            page.grid(row=0, column=0, sticky="nsew")
            self.pages[title] = page
        self.current = title
        page = self.pages[title]
        page.grid()
        page.on_show()
        for name, button in self.nav_buttons.items():
            button.configure(fg_color=COLORS["accent_dark"] if name == title else "transparent")

    # ------------------------------------------------------------ session
    def _touch(self, _event=None):
        auth.session.touch()

    def _end_simulation_if_running(self):
        """A running simulation is always stopped and saved before leaving."""
        if self.simulator.running:
            try:
                self.simulator.stop()
            except Exception:            # noqa: BLE001 - leaving anyway
                self.simulator.running = False

    def logout(self):
        if not messagebox.askyesno("Logout", "Do you want to log out?"):
            return
        self._end_simulation_if_running()
        auth.logout()
        self.show_login()

    def _session_expired(self):
        self._end_simulation_if_running()
        auth.session.clear()
        messagebox.showwarning("Session expired", "You were signed out after a period of inactivity.")
        self.show_login()

    def _watch_session(self):
        if self.shell is not None and not auth.session.is_authenticated:
            self._session_expired()
        self.after(SESSION_CHECK_MS, self._watch_session)

    def on_close(self):
        self._end_simulation_if_running()
        if auth.session.admin_id is not None:
            auth.logout()
        self.destroy()


if __name__ == "__main__":
    App().mainloop()
