"""Login screen (Module A - user authentication, GUI side).

The actual checking (bcrypt, lockout, session) lives in authentication/auth.py.
This file only collects the input and shows friendly messages.
"""
import customtkinter as ctk

from authentication import auth
from config.settings import APP_NAME, COLORS
from database import connection as db
from gui.widgets import font, labeled_entry, primary_button, run_async


class LoginView(ctk.CTkFrame):
    def __init__(self, parent, on_success):
        super().__init__(parent, fg_color=COLORS["bg"])
        self.on_success = on_success
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=1)

        card = ctk.CTkFrame(self, fg_color=COLORS["card"], corner_radius=16,
                            border_width=1, border_color=COLORS["border"])
        card.grid(row=0, column=0)
        inner = ctk.CTkFrame(card, fg_color="transparent")
        inner.pack(padx=44, pady=34)

        ctk.CTkLabel(inner, text="⛨", font=font(46), text_color=COLORS["accent"]).pack()
        ctk.CTkLabel(inner, text=APP_NAME, font=font(24, "bold"),
                     text_color=COLORS["text"]).pack(pady=(0, 2))
        ctk.CTkLabel(inner, text="Keylogger Simulation & Detection · Cybersecurity Education",
                     font=font(11), text_color=COLORS["muted"]).pack(pady=(0, 10))

        self.username = labeled_entry(inner, "Username", width=320)
        self.password = labeled_entry(inner, "Password", show="•", width=320)

        self.show_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(inner, text="Show password", variable=self.show_var, command=self._toggle,
                        font=font(12), text_color=COLORS["muted"], fg_color=COLORS["accent_dark"],
                        border_color=COLORS["border"], checkbox_width=18, checkbox_height=18
                        ).pack(anchor="w", pady=(10, 0))

        self.message = ctk.CTkLabel(inner, text="", font=font(12), text_color=COLORS["high"],
                                    wraplength=320, justify="left")
        self.message.pack(anchor="w", pady=(10, 0))

        self.button = primary_button(inner, "Sign in", self.submit, width=320)
        self.button.pack(pady=(8, 0))

        status_row = ctk.CTkFrame(inner, fg_color="transparent")
        status_row.pack(fill="x", pady=(16, 0))
        self.db_status = ctk.CTkLabel(status_row, text="● Checking database…", font=font(11),
                                      text_color=COLORS["muted"])
        self.db_status.pack(side="left")
        ctk.CTkButton(status_row, text="Retry", width=50, height=22, font=font(11),
                      fg_color="transparent", hover_color=COLORS["card_hover"],
                      text_color=COLORS["accent"], command=self.check_db).pack(side="right")

        for entry in (self.username, self.password):
            entry.bind("<Return>", lambda _e: self.submit())
        self.username.focus_set()
        self.check_db()

    # ------------------------------------------------------------------ actions
    def _toggle(self):
        self.password.configure(show="" if self.show_var.get() else "•")

    def check_db(self):
        self.db_status.configure(text="● Checking database…", text_color=COLORS["muted"])
        run_async(self, db.check_connection, self._db_checked)

    def _db_checked(self, result, error):
        ok = error is None and result and result[0]
        if ok:
            self.db_status.configure(text="● Database connected", text_color=COLORS["low"])
        else:
            self.db_status.configure(text="● Database offline - see README troubleshooting",
                                     text_color=COLORS["high"])

    def submit(self):
        username, password = self.username.get(), self.password.get()
        self.message.configure(text="")
        self.button.configure(state="disabled", text="Signing in…")
        run_async(self, lambda: auth.login(username, password), self._done)

    def _done(self, _value, error):
        self.button.configure(state="normal", text="Sign in")
        if error is None:
            self.password.delete(0, "end")
            self.on_success()          # last: this destroys the login screen
            return
        if isinstance(error, auth.AuthError):
            self.message.configure(text=str(error))
        elif isinstance(error, db.DatabaseError):
            self.message.configure(text="The database is not available. Start PostgreSQL and "
                                        "check the .env file, then press Retry.")
            self._db_checked(None, error)
        else:
            self.message.configure(text=f"Unexpected error: {error}")
        self.password.delete(0, "end")
