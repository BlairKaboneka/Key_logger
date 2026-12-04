"""Tests: activity logging, search / date filters, authorised deletion, CSV report generation."""
import csv
from datetime import datetime, timedelta

import pytest

from authentication import auth
from database import connection as db
from modules import activity_logs, report_generator


def add_session(text, start, keystrokes=5):
    sid = db.insert_returning(
        "INSERT INTO simulation_sessions (start_time, end_time, total_keystrokes) VALUES (%s, %s, %s) "
        "RETURNING session_id", (start, start + timedelta(minutes=1), keystrokes))
    db.execute("INSERT INTO simulation_logs (session_id, demonstration_input) VALUES (%s, %s)", (sid, text))
    return sid


# ------------------------------------------------------------------ activity logging
def test_log_event_is_stored_with_timestamp(clean_db):
    db.log_event("UNIT_TEST", "hello event")
    row = db.fetch_one("SELECT * FROM security_events WHERE event_type = 'UNIT_TEST'")
    assert row["description"] == "hello event" and row["event_timestamp"] is not None


def test_histories_and_latest_events(clean_db):
    add_session("hello", datetime.now())
    db.execute("INSERT INTO detection_logs (process_name, process_id, detection_reason, risk_level) "
               "VALUES ('a.exe', 1, 'why', 'Low')")
    db.log_event("E1", "first")
    assert len(activity_logs.simulation_history()) == 1
    assert len(activity_logs.detection_history()) == 1
    assert activity_logs.latest_events(5)[0]["event_type"] == "E1"


def test_search_records(clean_db):
    add_session("quick brown fox", datetime.now())
    add_session("lazy dog", datetime.now())
    assert [r["demonstration_input"] for r in activity_logs.simulation_history(search="fox")] == ["quick brown fox"]
    assert activity_logs.simulation_history(search="nothing-matches") == []


def test_search_treats_percent_and_underscore_literally(clean_db):
    add_session("plain text", datetime.now())
    assert activity_logs.simulation_history(search="%") == []     # '%' must not act as a wildcard
    assert activity_logs.simulation_history(search="_") == []


def test_search_text_cannot_inject_sql(clean_db):
    add_session("plain text", datetime.now())
    assert activity_logs.simulation_history(search="'; DROP TABLE simulation_sessions; --") == []
    assert db.fetch_one("SELECT COUNT(*) AS n FROM simulation_sessions")["n"] == 1


def test_filter_by_date(clean_db):
    now = datetime.now()
    add_session("old session", now - timedelta(days=10))
    add_session("new session", now)
    today = now.strftime("%Y-%m-%d")
    old_day = (now - timedelta(days=10)).strftime("%Y-%m-%d")
    assert [r["demonstration_input"] for r in activity_logs.simulation_history(date_from=today)] == ["new session"]
    assert [r["demonstration_input"] for r in activity_logs.simulation_history(date_to=old_day)] == ["old session"]
    assert len(activity_logs.simulation_history(date_from=old_day, date_to=today)) == 2


def test_detection_history_risk_filter(clean_db):
    for name, risk in (("a.exe", "Low"), ("b.exe", "High")):
        db.execute("INSERT INTO detection_logs (process_name, process_id, detection_reason, risk_level) "
                   "VALUES (%s, 1, 'r', %s)", (name, risk))
    assert [r["process_name"] for r in activity_logs.detection_history(risk="High")] == ["b.exe"]
    assert len(activity_logs.detection_history(risk="All")) == 2


# -------------------------------------------------------------- authorised deletion
def test_delete_requires_login(clean_db):
    sid = add_session("x", datetime.now())
    with pytest.raises(auth.AuthError):
        activity_logs.delete_simulation_session(sid)
    assert db.fetch_one("SELECT 1 FROM simulation_sessions WHERE session_id = %s", (sid,))


def test_delete_session_removes_logs_and_records_event(logged_in):
    sid = add_session("x", datetime.now())
    assert activity_logs.delete_simulation_session(sid) == 1
    assert db.fetch_one("SELECT COUNT(*) AS n FROM simulation_logs")["n"] == 0
    assert db.fetch_one("SELECT 1 FROM security_events WHERE event_type = 'RECORD_DELETED'")


def test_delete_detection_and_delete_all_demonstrations(logged_in):
    did = db.insert_returning("INSERT INTO detection_logs (process_name, process_id, detection_reason, "
                              "risk_level) VALUES ('a', 1, 'r', 'Low') RETURNING detection_id")
    assert activity_logs.delete_detection(did) == 1
    add_session("a", datetime.now())
    add_session("b", datetime.now())
    assert activity_logs.delete_all_demonstration_records() == 2
    assert activity_logs.simulation_history() == []


# ----------------------------------------------------------------- dashboard numbers
def test_dashboard_stats(clean_db):
    add_session("a", datetime.now(), keystrokes=10)
    add_session("b", datetime.now(), keystrokes=15)
    for risk in ("Low", "Low", "High"):
        db.execute("INSERT INTO detection_logs (process_name, process_id, detection_reason, risk_level) "
                   "VALUES ('p', 1, 'r', %s)", (risk,))
    stats = activity_logs.dashboard_stats()
    assert stats["sessions"] == 2 and stats["keystrokes"] == 25
    assert stats["indicators"] == 3
    assert stats["by_risk"] == {"Low": 2, "Medium": 0, "High": 1}


# -------------------------------------------------------------------- CSV reports
def read_csv(path):
    with open(path, newline="", encoding="utf-8-sig") as handle:
        return list(csv.reader(handle))


def test_export_simulation_csv(clean_db, tmp_path):
    add_session("csv demo text", datetime.now(), keystrokes=13)
    path, count = report_generator.generate_csv_report("simulation", directory=tmp_path)
    rows = read_csv(path)
    assert count == 1 and path.exists() and path.suffix == ".csv"
    assert rows[0][:2] == ["session_id", "administrator"]
    assert "csv demo text" in rows[1] and "13" in rows[1]


def test_export_detection_and_events_csv(clean_db, tmp_path):
    db.execute("INSERT INTO detection_logs (process_name, process_id, detection_reason, risk_level) "
               "VALUES ('p.exe', 9, 'because', 'Medium')")
    db.log_event("EXPORT_TEST", "event row")
    det_path, det_count = report_generator.generate_csv_report("detection", directory=tmp_path)
    evt_path, evt_count = report_generator.generate_csv_report("events", directory=tmp_path)
    assert det_count == 1 and "Medium" in read_csv(det_path)[1]
    assert evt_count == 1 and "EXPORT_TEST" in read_csv(evt_path)[1]


def test_export_respects_search_filter(clean_db, tmp_path):
    add_session("keep me", datetime.now())
    add_session("drop me", datetime.now())
    _, count = report_generator.generate_csv_report("simulation", search="keep", directory=tmp_path)
    assert count == 1


def test_empty_export_still_creates_a_valid_file(clean_db, tmp_path):
    path, count = report_generator.generate_csv_report("simulation", directory=tmp_path)
    assert count == 0 and read_csv(path) == [["no_data"]]


def test_csv_formula_injection_is_neutralised(tmp_path):
    path = report_generator.export_csv([{"a": "=HYPERLINK(\"http://evil\")", "b": "+1+1", "c": "safe"}],
                                       tmp_path / "x.csv")
    row = read_csv(path)[1]
    assert row[0].startswith("'=") and row[1].startswith("'+") and row[2] == "safe"


def test_unknown_report_type_is_rejected(clean_db, tmp_path):
    with pytest.raises(ValueError):
        report_generator.generate_csv_report("nonsense", directory=tmp_path)


def test_summary_report_text_and_file(clean_db, tmp_path):
    add_session("a", datetime.now(), keystrokes=7)
    text = report_generator.build_summary_text()
    assert "Simulation sessions" in text and "heuristic" in text.lower()
    path = report_generator.save_summary_report(directory=tmp_path)
    assert path.exists() and "KEYLOGGER SECURITY REPORT" in path.read_text(encoding="utf-8")
