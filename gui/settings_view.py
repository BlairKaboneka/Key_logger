"""Settings page: account, password change, database check, new administrator, safety statement."""
from tkinter import messagebox

import customtkinter as ctk

from authentication import auth
from config import settings
from config.settings import COLORS
from database import connection as db
from gui.widgets import PageHeader, font, labeled_entry, primary_button, run_async
from utils.helpers import fmt_dt


def _card(parent, title):
    card = ctk.CTkFrame(parent, fg_color=COLORS["card"], corner_radius=12,
                        border_width=1, border_color=COLORS["border"])
    ctk.CTkLabel(card, text=title, font=font(14, "bold"), text_color=COLORS["accent"]).pack(
        anchor="w", padx=16, pady=(12, 0))
    body = ctk.CTkFrame(card, fg_color="transparent")
    body.pack(fill="both", expand=True, padx=16, pady=(0, 14))
    return card, body


class SettingsView(ctk.CTkFrame):
    def __init__(self, parent, app):
        super().__init__(parent, fg_color="transparent")
        self.app = app
        # Everything sits inside a scrollable area so no field is ever cut off
        # on small screens or with Windows display scaling (125% / 150%).
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)
        page = ctk.CTkScrollableFrame(self, fg_color="transparent")
        page.grid(row=0, column=0, sticky="nsew")
        page.grid_columnconfigure((0, 1), weight=1, uniform="c")
        PageHeader(page, "Settings", "Account, database connection and project safety statement."
                   ).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 10))

        # ---- account
        card, body = _card(page, "Account")
        card.grid(row=1, column=0, sticky="nsew", padx=(0, 8), pady=(0, 12))
        self.account_label = ctk.CTkLabel(body, text="", font=font(12), text_color=COLORS["text"], justify="left")
        self.account_label.pack(anchor="w", pady=(6, 0))
        ctk.CTkLabel(body, text="Change password", font=font(13, "bold"), text_color=COLORS["text"]).pack(
            anchor="w", pady=(12, 0))
        self.old_pw = labeled_entry(body, "Current password", show="•")
        self.new_pw = labeled_entry(body, "New password (8+ chars, upper, lower, digit)", show="•")
        self.pw_message = ctk.CTkLabel(body, text="", font=font(12), wraplength=360, justify="left")
        self.pw_message.pack(anchor="w", pady=(6, 0))
        primary_button(body, "Update password", self.change_password, width=160).pack(anchor="w", pady=(6, 0))

        # ---- database
        card, body = _card(page, "Database connection")
        card.grid(row=1, column=1, sticky="nsew", padx=(8, 0), pady=(0, 12))
        cfg = db.get_config()
        ctk.CTkLabel(body, justify="left", font=font(12), text_color=COLORS["text"],
                     text=f"Host: {cfg['host']}\nPort: {cfg['port']}\nDatabase: {cfg['dbname']}\n"
                          f"User: {cfg['user']}\nPassword: (read from .env, never shown)\n\n"
                          f"Session timeout: {settings.SESSION_TIMEOUT_MINUTES} minutes of inactivity\n"
                          f"Password hashing: bcrypt (cost {settings.BCRYPT_ROUNDS})").pack(anchor="w", pady=(6, 0))
        self.db_message = ctk.CTkLabel(body, text="", font=font(12), wraplength=360, justify="left")
        self.db_message.pack(anchor="w", pady=(10, 0))
        primary_button(body, "Test connection", self.test_db, width=160).pack(anchor="w", pady=(6, 0))

        # ---- new administrator
        card, body = _card(page, "Create administrator")
        card.grid(row=2, column=0, sticky="nsew", padx=(0, 8))
        self.new_user = labeled_entry(body, "Username (3-50: letters, digits, . _ -)")
        self.new_user_pw = labeled_entry(body, "Password (8+ chars, upper, lower, digit)", show="•")
        self.user_message = ctk.CTkLabel(body, text="", font=font(12), wraplength=360, justify="left")
        self.user_message.pack(anchor="w", pady=(6, 0))
        primary_button(body, "Create administrator", self.create_admin, width=180).pack(anchor="w", pady=(6, 0))

        # ---- safety statement
        card, body = _card(page, "Safety statement")
        card.grid(row=2, column=1, sticky="nsew", padx=(8, 0))
        ctk.CTkLabel(body, justify="left", wraplength=380, font=font(12), text_color=COLORS["text"],
                     text="This application is for education. Its simulator:\n\n"
                          "•  records keys ONLY inside its own demonstration box, with your consent\n"
                          "•  never captures keystrokes in other windows or system-wide\n"
                          "•  never runs hidden or as a background service\n"
                          "•  never stores credentials or personal data\n"
                          "•  never sends anything over a network\n\n"
                          "The detector is heuristic: it cannot prove a computer is clean."
                     ).pack(anchor="w", pady=(6, 0))

    def on_show(self):
        s = auth.session
        self.account_label.configure(
            text=f"Signed in as: {s.username}\nRole: {s.role}\nLogin time: {fmt_dt(s.login_time)}")

    def on_hide(self):
        pass

    # ----------------------------------------------------------------- actions
    def _say(self, label, text, ok):
        label.configure(text=text, text_color=COLORS["low"] if ok else COLORS["high"])

    def change_password(self):
        try:
            auth.change_password(self.old_pw.get(), self.new_pw.get())
        except (auth.AuthError, db.DatabaseError) as exc:
            self._say(self.pw_message, str(exc), False)
            return
        self.old_pw.delete(0, "end")
        self.new_pw.delete(0, "end")
        self._say(self.pw_message, "Password updated.", True)

    def create_admin(self):
        try:
            auth.create_administrator(self.new_user.get(), self.new_user_pw.get())
        except (auth.AuthError, db.DatabaseError) as exc:
            self._say(self.user_message, str(exc), False)
            return
        db.log_event("ADMIN_CREATED", f"Administrator '{self.new_user.get().strip()}' created "
                                      f"by '{auth.session.username}'.")
        self.new_user.delete(0, "end")
        self.new_user_pw.delete(0, "end")
        self._say(self.user_message, "Administrator created.", True)

    def test_db(self):
        self.db_message.configure(text="Testing…", text_color=COLORS["muted"])

        def done(result, error):
            ok, message = result if error is None else (False, str(error))
            self._say(self.db_message, ("Connected: " if ok else "Failed: ") + message, ok)

        run_async(self, db.check_connection, done)
