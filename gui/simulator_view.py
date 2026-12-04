"""Keylogger SIMULATOR page (Module B).

Consent and safety boundaries, enforced here and in modules/simulator.py:
  * Recording is impossible until the user ticks the consent box AND presses Start.
  * The demonstration text box is DISABLED while the simulation is stopped.
  * The key handler is bound to this ONE text box with Tkinter's normal widget
    binding. Tkinter only delivers a key event to a widget while it has focus,
    so nothing typed in any other window or in any other part of this app can
    reach the simulator. There is no global hook and no keyboard library.
  * Pasting is blocked so no outside text (e.g. a copied password) can enter.
  * Everything is shown on screen in the monitoring panel; nothing is hidden,
    and nothing is sent over a network.
"""
from tkinter import messagebox

import customtkinter as ctk

from authentication import auth
from config.settings import COLORS
from database import connection as db
from gui.widgets import PageHeader, StatCard, font, primary_button
from modules.simulator import SimulationError
from utils.helpers import fmt_dt


class SimulatorView(ctk.CTkFrame):
    def __init__(self, parent, app):
        super().__init__(parent, fg_color="transparent")
        self.app = app
        self.engine = app.simulator
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=1)

        PageHeader(self, "Keylogger Simulator",
                   "A controlled demonstration of what a keylogger records. It captures keystrokes "
                   "ONLY inside the demonstration box below, only while the simulation is running."
                   ).grid(row=0, column=0, sticky="w", pady=(0, 10))

        warn = ctk.CTkFrame(self, fg_color="#2a2110", border_width=1, border_color=COLORS["medium"], corner_radius=8)
        warn.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        ctk.CTkLabel(warn, text="⚠  Never type real passwords, card numbers or personal data. Use harmless "
                                "sample text such as 'hello cybersecurity class'. Text that looks sensitive is "
                                "refused when saving.", font=font(12), text_color=COLORS["medium"],
                     wraplength=1000, justify="left").pack(anchor="w", padx=12, pady=8)

        self._build_controls()
        self._build_panels()
        self._refresh_state()

    # ------------------------------------------------------------------ layout
    def _build_controls(self):
        card = ctk.CTkFrame(self, fg_color=COLORS["card"], corner_radius=12,
                            border_width=1, border_color=COLORS["border"])
        card.grid(row=2, column=0, sticky="ew", pady=(0, 10))
        card.grid_columnconfigure(0, weight=1)
        card.grid_columnconfigure(1, minsize=230)

        left = ctk.CTkFrame(card, fg_color="transparent")
        left.grid(row=0, column=0, sticky="w", padx=16, pady=12)

        self.consent_var = ctk.BooleanVar(value=False)
        self.consent = ctk.CTkCheckBox(
            left, variable=self.consent_var, font=font(13, "bold"), text_color=COLORS["text"],
            fg_color=COLORS["accent_dark"], border_color=COLORS["border"],
            text="I understand and consent to this keystroke-recording demonstration")
        self.consent.pack(anchor="w")
        ctk.CTkLabel(left, font=font(11), text_color=COLORS["muted"], justify="left", wraplength=430,
                     text="Only text typed in the demonstration box is recorded. It stays on this computer, "
                          "and I will not type real credentials.").pack(anchor="w", padx=(28, 0), pady=(2, 0))

        buttons = ctk.CTkFrame(left, fg_color="transparent")
        buttons.pack(anchor="w", pady=(10, 0))
        self.start_btn = primary_button(buttons, "▶  Start Simulation", self.start, width=170, color="#0b7a4b")
        self.start_btn.pack(side="left")
        self.stop_btn = primary_button(buttons, "■  Stop & Save", self.stop, width=150, color="#a32a2a")
        self.stop_btn.pack(side="left", padx=8)
        self.clear_btn = primary_button(buttons, "⌫  Clear", self.clear, width=110, color=COLORS["border"])
        self.clear_btn.pack(side="left")

        info = ctk.CTkFrame(card, fg_color="transparent")
        info.grid(row=0, column=1, sticky="e", padx=16)
        self.status_label = ctk.CTkLabel(info, text="● STOPPED", font=font(16, "bold"), text_color=COLORS["muted"])
        self.status_label.pack(anchor="e")
        self.start_label = ctk.CTkLabel(info, text="Started: -", font=font(12), text_color=COLORS["muted"])
        self.start_label.pack(anchor="e")
        self.stop_label = ctk.CTkLabel(info, text="Stopped: -", font=font(12), text_color=COLORS["muted"])
        self.stop_label.pack(anchor="e")

        self.counter = StatCard(card, "Recorded keystrokes", "0", COLORS["accent"])
        self.counter.grid(row=0, column=2, padx=16, pady=10)

    def _build_panels(self):
        body = ctk.CTkFrame(self, fg_color="transparent")
        body.grid(row=3, column=0, sticky="nsew")
        body.grid_columnconfigure((0, 1), weight=1, uniform="p")
        body.grid_rowconfigure(0, weight=1)

        left = ctk.CTkFrame(body, fg_color=COLORS["card"], corner_radius=12,
                            border_width=1, border_color=COLORS["border"])
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        ctk.CTkLabel(left, text="1 · Demonstration input  (the ONLY place keys are recorded)",
                     font=font(13, "bold"), text_color=COLORS["accent"]).pack(anchor="w", padx=14, pady=(12, 4))
        self.input = ctk.CTkTextbox(left, fg_color=COLORS["bg"], text_color=COLORS["text"],
                                    border_width=1, border_color=COLORS["border"], font=font(14), wrap="word")
        self.input.pack(fill="both", expand=True, padx=14, pady=(0, 14))
        # The one and only key binding in the simulator: THIS widget.
        self.input.bind("<Key>", self._on_key)
        for sequence in ("<<Paste>>", "<Control-v>", "<Control-V>", "<Shift-Insert>", "<Button-2>"):
            self.input.bind(sequence, lambda _e: "break")

        right = ctk.CTkFrame(body, fg_color=COLORS["card"], corner_radius=12,
                             border_width=1, border_color=COLORS["border"])
        right.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        right.grid_columnconfigure(0, weight=1)
        right.grid_rowconfigure(1, weight=3)
        right.grid_rowconfigure(3, weight=2)
        ctk.CTkLabel(right, text="2 · Monitoring panel  (what a keylogger would log)",
                     font=font(13, "bold"), text_color=COLORS["accent"]).grid(row=0, column=0, sticky="w", padx=14, pady=(12, 4))
        self.timeline = ctk.CTkTextbox(right, fg_color=COLORS["bg"], text_color="#7dd3fc", state="disabled",
                                       border_width=1, border_color=COLORS["border"], font=ctk.CTkFont(family="Consolas", size=12))
        self.timeline.grid(row=1, column=0, sticky="nsew", padx=14)
        ctk.CTkLabel(right, text="Reconstructed text stream", font=font(12, "bold"),
                     text_color=COLORS["muted"]).grid(row=2, column=0, sticky="w", padx=14, pady=(8, 2))
        self.stream = ctk.CTkTextbox(right, fg_color=COLORS["bg"], text_color=COLORS["text"], state="disabled",
                                     border_width=1, border_color=COLORS["border"], font=font(13), wrap="word")
        self.stream.grid(row=3, column=0, sticky="nsew", padx=14, pady=(0, 14))

    # ----------------------------------------------------------------- helpers
    def _set_text(self, box, text):
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.insert("1.0", text)
        box.configure(state="disabled")

    def _append(self, box, text):
        box.configure(state="normal")
        box.insert("end", text)
        box.see("end")
        box.configure(state="disabled")

    def _refresh_state(self):
        running = self.engine.running
        self.start_btn.configure(state="disabled" if running else "normal")
        self.stop_btn.configure(state="normal" if running else "disabled")
        self.consent.configure(state="disabled" if running else "normal")
        self.status_label.configure(text="● RUNNING" if running else "● STOPPED",
                                    text_color=COLORS["low"] if running else COLORS["muted"])
        self.start_label.configure(text=f"Started: {fmt_dt(self.engine.start_time)}")
        self.stop_label.configure(text=f"Stopped: {fmt_dt(self.engine.end_time) if not running else '-'}")
        self.counter.set(self.engine.keystroke_count)
        self.input.configure(state="normal" if running else "disabled")

    def on_show(self):
        self._refresh_state()

    def on_hide(self):
        pass

    # ----------------------------------------------------------------- actions
    def start(self):
        if not self.consent_var.get():
            messagebox.showwarning("Consent required",
                                   "Please tick the consent box before starting the simulation.")
            return
        try:
            self.engine.start(auth.session.admin_id)
        except (SimulationError, db.DatabaseError) as exc:
            messagebox.showerror("Cannot start simulation", str(exc))
            return
        self._clear_displays()
        self._refresh_state()
        self.input.focus_set()

    def _on_key(self, event):
        """Called by Tkinter ONLY for keys pressed while the demo box has focus."""
        if not self.engine.running:
            return "break"
        auth.session.touch()            # typing in the demo box counts as activity
        keysym, char = event.keysym, event.char
        if event.state & 0x4 and len(keysym) == 1:      # Ctrl held: a shortcut, not text
            keysym, char = f"Ctrl+{keysym}", ""
        label = self.engine.register_key(keysym, char)
        if label is None:
            return None
        stamp = self.engine.key_events[-1][0].strftime("%H:%M:%S")
        self._append(self.timeline, f"{stamp}   {label}\n")
        self._set_text(self.stream, self.engine.recorded_text())
        self.counter.set(self.engine.keystroke_count)
        return None

    def stop(self):
        try:
            result = self.engine.stop()
        except (SimulationError, db.DatabaseError) as exc:
            messagebox.showerror("Cannot stop simulation", str(exc))
            self._refresh_state()
            return
        self._refresh_state()
        text = (f"Session {result['session_id']} finished.\n"
                f"Keystrokes recorded: {result['keystrokes']}\n\n{result['message']}")
        if result["text_saved"]:
            messagebox.showinfo("Simulation saved", text)
        else:
            messagebox.showwarning("Simulation saved (text not stored)", text)

    def clear(self):
        """Clear the demonstration records shown on screen (database rows are kept;
        administrators can delete stored sessions in Activity Logs)."""
        self.engine.clear()
        self._clear_displays()
        self.counter.set(0)

    def _clear_displays(self):
        was_disabled = self.input.cget("state") == "disabled"
        self.input.configure(state="normal")
        self.input.delete("1.0", "end")
        if was_disabled:
            self.input.configure(state="disabled")
        self._set_text(self.timeline, "")
        self._set_text(self.stream, "")
