"""Tests: starting/stopping simulations, keystroke counting, and the safety boundaries."""
import ast
from pathlib import Path

import pytest

from database import connection as db
from modules.simulator import SimulationEngine, SimulationError

ROOT = Path(__file__).resolve().parent.parent


def type_text(engine, text):
    for ch in text:
        engine.register_key("space" if ch == " " else ch, ch)


# ------------------------------------------------- pure logic (no database required)
def test_keys_are_ignored_when_simulation_is_not_running():
    engine = SimulationEngine()
    assert engine.register_key("a", "a") is None
    assert engine.keystroke_count == 0


def test_status_text():
    assert SimulationEngine().status == "STOPPED"


# ------------------------------------------------------------- with PostgreSQL
def test_start_creates_a_session_row(clean_db):
    engine = SimulationEngine()
    session_id = engine.start()
    assert engine.running and engine.status == "RUNNING"
    row = db.fetch_one("SELECT * FROM simulation_sessions WHERE session_id = %s", (session_id,))
    assert row["start_time"] is not None and row["end_time"] is None
    engine.stop()


def test_cannot_start_twice_or_stop_when_idle(clean_db):
    engine = SimulationEngine()
    with pytest.raises(SimulationError):
        engine.stop()
    engine.start()
    with pytest.raises(SimulationError):
        engine.start()
    engine.stop()


def test_keystroke_counting(clean_db):
    engine = SimulationEngine()
    engine.start()
    type_text(engine, "Hello")
    assert engine.keystroke_count == 5
    assert engine.register_key("Shift_L", "") is None           # modifiers are not counted
    assert engine.register_key("Control_L", "") is None
    assert engine.keystroke_count == 5
    assert engine.register_key("BackSpace", "\x08") == "[BackSpace]"
    assert engine.register_key("Return", "\r") == "[Return]"
    assert engine.keystroke_count == 7
    engine.stop()


def test_recorded_text_reconstruction(clean_db):
    engine = SimulationEngine()
    engine.start()
    type_text(engine, "Helo")
    engine.register_key("BackSpace", "\x08")
    type_text(engine, "lo world")
    assert engine.recorded_text() == "Hello world"
    engine.stop()


def test_stop_saves_totals_and_demo_text(clean_db):
    engine = SimulationEngine()
    sid = engine.start()
    type_text(engine, "hello cybersecurity class")
    result = engine.stop()
    assert result["text_saved"] is True and result["keystrokes"] == 25
    session = db.fetch_one("SELECT * FROM simulation_sessions WHERE session_id = %s", (sid,))
    assert session["total_keystrokes"] == 25
    assert session["end_time"] is not None and session["end_time"] >= session["start_time"]
    log = db.fetch_one("SELECT * FROM simulation_logs WHERE session_id = %s", (sid,))
    assert log["demonstration_input"] == "hello cybersecurity class"
    assert not engine.running


def test_keys_after_stop_are_not_recorded(clean_db):
    engine = SimulationEngine()
    engine.start()
    type_text(engine, "abc")
    engine.stop()
    assert engine.register_key("d", "d") is None
    assert engine.keystroke_count == 3


@pytest.mark.parametrize("secret", [
    "password: hunter2", "my email is student@example.com", "card 4111 1111 1111 1111", "api_key=abcd"])
def test_sensitive_looking_text_is_never_stored(clean_db, secret):
    engine = SimulationEngine()
    sid = engine.start()
    type_text(engine, secret)
    result = engine.stop()
    assert result["text_saved"] is False
    assert db.fetch_one("SELECT COUNT(*) AS n FROM simulation_logs WHERE session_id = %s", (sid,))["n"] == 0
    # ...but the session itself and a security event are recorded
    assert db.fetch_one("SELECT 1 FROM simulation_sessions WHERE session_id = %s", (sid,))
    assert db.fetch_one("SELECT 1 FROM security_events WHERE event_type = 'SENSITIVE_INPUT_BLOCKED'")


def test_empty_demo_text_is_not_stored(clean_db):
    engine = SimulationEngine()
    engine.start()
    result = engine.stop()
    assert result["text_saved"] is False and result["keystrokes"] == 0


def test_clear_resets_counters_but_not_database(clean_db):
    engine = SimulationEngine()
    sid = engine.start()
    type_text(engine, "abc")
    engine.clear()
    assert engine.keystroke_count == 0 and engine.recorded_text() == ""
    assert db.fetch_one("SELECT 1 FROM simulation_sessions WHERE session_id = %s", (sid,))
    engine.stop()


def test_start_and_stop_events_are_logged(clean_db):
    engine = SimulationEngine()
    engine.start()
    engine.stop()
    types = {r["event_type"] for r in db.fetch_all("SELECT event_type FROM security_events")}
    assert {"SIMULATION_STARTED", "SIMULATION_STOPPED"} <= types


# ------------------------------------------- safety boundaries (static source checks)
FORBIDDEN_IMPORTS = {"pynput", "keyboard", "pyhook", "pyxhook", "win32api", "win32con", "ctypes",
                     "socket", "requests", "urllib", "http", "smtplib", "ftplib", "subprocess",
                     "threading", "multiprocessing"}


def imported_modules(path):
    tree = ast.parse(Path(path).read_text(encoding="utf-8"))
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module.split(".")[0])
    return found


def test_simulator_module_has_no_keyboard_hook_network_or_background_imports():
    assert not imported_modules(ROOT / "modules" / "simulator.py") & FORBIDDEN_IMPORTS


def test_simulator_view_has_no_hook_or_network_imports():
    assert not imported_modules(ROOT / "gui" / "simulator_view.py") & FORBIDDEN_IMPORTS


def test_simulator_view_binds_keys_only_to_its_own_text_box():
    source = (ROOT / "gui" / "simulator_view.py").read_text(encoding="utf-8")
    assert "bind_all" not in source and "grab_set_global" not in source
    assert 'self.input.bind("<Key>"' in source
