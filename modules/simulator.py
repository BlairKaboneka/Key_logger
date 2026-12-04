"""Educational keylogger SIMULATOR (the "attack side" demonstration).

IMPORTANT - what this module does and does NOT do
-------------------------------------------------
* It never talks to the operating system keyboard. There is no global hook,
  no pynput, no keyboard library, no background service.
* The GUI binds an ordinary Tkinter ``<Key>`` event to ONE text box that
  belongs to this application. Tkinter itself only delivers key events for
  that widget while it has focus, so nothing typed anywhere else can reach
  this code.
* The simulation only runs between Start and Stop, with a visible status
  banner, and everything stays in memory/PostgreSQL on the local machine.
  Nothing is sent over a network.
* Text that looks like a password, card number or e-mail address is refused
  at save time (see utils.validators).

This file contains only the logic (counting, state, saving). The GUI lives in
gui/simulator_view.py, so the logic can be unit-tested without a window.
"""
from datetime import datetime

from database import connection as db
from utils import validators
from utils.helpers import now

# Keys that are modifiers only: they are not counted as keystrokes.
MODIFIER_KEYS = {
    "Shift_L", "Shift_R", "Control_L", "Control_R", "Alt_L", "Alt_R",
    "Caps_Lock", "Num_Lock", "Scroll_Lock", "Meta_L", "Meta_R",
    "Super_L", "Super_R", "Win_L", "Win_R",
}


class SimulationError(Exception):
    """Raised for invalid simulator actions (e.g. starting twice)."""


class SimulationEngine:
    """State machine: idle -> running -> stopped."""

    def __init__(self):
        self.reset()

    # ------------------------------------------------------------------ state
    def reset(self):
        self.session_id = None
        self.running = False
        self.start_time = None
        self.end_time = None
        self.keystroke_count = 0
        self.key_events = []          # list of (timestamp, key label)

    @property
    def status(self):
        return "RUNNING" if self.running else "STOPPED"

    # ---------------------------------------------------------------- control
    def start(self, admin_id=None):
        """Begin a session and create its row in simulation_sessions."""
        if self.running:
            raise SimulationError("A simulation is already running.")
        self.reset()
        self.start_time = now()
        self.session_id = db.insert_returning(
            "INSERT INTO simulation_sessions (admin_id, start_time, total_keystrokes) "
            "VALUES (%s, %s, 0) RETURNING session_id",
            (admin_id, self.start_time),
        )
        self.running = True
        db.log_event("SIMULATION_STARTED", f"Simulation session {self.session_id} started.")
        return self.session_id

    def register_key(self, keysym, char=""):
        """Record one key press made INSIDE the demonstration text box.

        Returns the label added to the monitoring panel, or None when the key
        was ignored (simulation stopped or a pure modifier key).
        """
        if not self.running or keysym in MODIFIER_KEYS:
            return None
        self.keystroke_count += 1
        label = char if (char and char.isprintable() and char != " ") else (
            "[SPACE]" if char == " " else f"[{keysym}]")
        self.key_events.append((now(), label))
        return label

    def recorded_text(self):
        """Printable characters captured so far, in order (for the monitor panel)."""
        out = []
        for _, label in self.key_events:
            if label == "[SPACE]":
                out.append(" ")
            elif label == "[Return]":
                out.append("\n")
            elif label == "[BackSpace]":
                if out:
                    out.pop()
            elif not (label.startswith("[") and len(label) > 1):
                out.append(label)
        return "".join(out)

    def stop(self, demo_text=None):
        """End the session, update totals and (if safe) store the demo text.

        Returns a dict describing the outcome so the GUI can tell the user
        exactly what was or was not saved.
        """
        if not self.running:
            raise SimulationError("No simulation is running.")
        self.running = False
        self.end_time = now()
        db.execute(
            "UPDATE simulation_sessions SET end_time = %s, total_keystrokes = %s "
            "WHERE session_id = %s",
            (self.end_time, self.keystroke_count, self.session_id),
        )
        text = self.recorded_text() if demo_text is None else demo_text
        saved, message = self.save_demo_text(text)
        db.log_event(
            "SIMULATION_STOPPED",
            f"Session {self.session_id} stopped. Keystrokes: {self.keystroke_count}. "
            f"Demo text saved: {'yes' if saved else 'no'}.",
        )
        return {
            "session_id": self.session_id,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "keystrokes": self.keystroke_count,
            "text_saved": saved,
            "message": message,
        }

    def save_demo_text(self, text):
        """Validate and store demonstration text. Returns (saved, message)."""
        ok, msg = validators.validate_demo_text(text)
        if not ok:
            if text and validators.contains_sensitive_data(text):
                db.log_event("SENSITIVE_INPUT_BLOCKED",
                             f"Session {self.session_id}: demonstration text was NOT stored "
                             "because it looked sensitive.")
            return False, msg
        db.execute(
            "INSERT INTO simulation_logs (session_id, demonstration_input) VALUES (%s, %s)",
            (self.session_id, text),
        )
        return True, "Demonstration input saved to PostgreSQL."

    def clear(self):
        """Clear the in-memory demonstration records (the database is untouched)."""
        self.key_events = []
        self.keystroke_count = 0
