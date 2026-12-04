"""Tests: PostgreSQL connection, schema, constraints, insertion and retrieval."""
import pytest

from database import connection as db
from database import initialize_db

EXPECTED_TABLES = {"administrators", "simulation_sessions", "simulation_logs",
                   "detection_logs", "security_events"}


def test_connection_succeeds(test_database):
    ok, message = db.check_connection()
    assert ok is True
    assert "PostgreSQL" in message


def test_connection_failure_is_reported_gracefully(test_database):
    """A wrong port must raise our friendly DatabaseError, not crash with a traceback."""
    good = db.get_config()
    db.configure(port=1)
    try:
        ok, message = db.check_connection()
        assert ok is False
        assert "Cannot connect to PostgreSQL" in message
        with pytest.raises(db.DatabaseError):
            db.fetch_all("SELECT 1")
    finally:
        db.configure(port=good["port"])


def test_all_required_tables_exist(test_database):
    rows = db.fetch_all("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'")
    assert EXPECTED_TABLES <= {r["table_name"] for r in rows}


def test_expected_columns_exist(test_database):
    rows = db.fetch_all("SELECT column_name FROM information_schema.columns "
                        "WHERE table_name = 'detection_logs'")
    assert {r["column_name"] for r in rows} >= {
        "detection_id", "process_name", "process_id", "detection_reason", "risk_level", "detection_time"}


def test_indexes_were_created(test_database):
    rows = db.fetch_all("SELECT indexname FROM pg_indexes WHERE schemaname = 'public' "
                        "AND indexname LIKE 'idx\\_%'")
    assert len(rows) >= 9


def test_schema_script_is_idempotent(test_database):
    initialize_db.create_tables()      # running it a second time must not fail
    initialize_db.create_tables()


def test_insert_and_retrieve(clean_db):
    new_id = db.insert_returning(
        "INSERT INTO detection_logs (process_name, process_id, detection_reason, risk_level) "
        "VALUES (%s, %s, %s, %s) RETURNING detection_id", ("demo.exe", 1234, "unit test", "Low"))
    row = db.fetch_one("SELECT * FROM detection_logs WHERE detection_id = %s", (new_id,))
    assert row["process_name"] == "demo.exe"
    assert row["process_id"] == 1234
    assert row["risk_level"] == "Low"
    assert row["detection_time"] is not None            # default CURRENT_TIMESTAMP


def test_update_and_delete(clean_db):
    new_id = db.insert_returning(
        "INSERT INTO security_events (event_type, description) VALUES (%s, %s) RETURNING event_id",
        ("T", "before"))
    assert db.execute("UPDATE security_events SET description = %s WHERE event_id = %s", ("after", new_id)) == 1
    assert db.fetch_one("SELECT description FROM security_events WHERE event_id = %s", (new_id,))["description"] == "after"
    assert db.execute("DELETE FROM security_events WHERE event_id = %s", (new_id,)) == 1
    assert db.fetch_one("SELECT 1 FROM security_events WHERE event_id = %s", (new_id,)) is None


def test_invalid_risk_level_is_rejected_by_check_constraint(clean_db):
    with pytest.raises(db.DatabaseError):
        db.execute("INSERT INTO detection_logs (process_name, process_id, detection_reason, risk_level) "
                   "VALUES ('x', 1, 'y', 'Critical')")


def test_duplicate_username_is_rejected_by_unique_constraint(admin_user):
    with pytest.raises(db.DatabaseError):
        db.execute("INSERT INTO administrators (username, password_hash) VALUES ('tester', 'h')")


def test_negative_keystrokes_rejected(clean_db):
    with pytest.raises(db.DatabaseError):
        db.execute("INSERT INTO simulation_sessions (start_time, total_keystrokes) VALUES (NOW(), -5)")


def test_deleting_a_session_cascades_to_its_logs(clean_db):
    sid = db.insert_returning("INSERT INTO simulation_sessions (start_time) VALUES (NOW()) RETURNING session_id")
    db.execute("INSERT INTO simulation_logs (session_id, demonstration_input) VALUES (%s, 'hello')", (sid,))
    db.execute("DELETE FROM simulation_sessions WHERE session_id = %s", (sid,))
    assert db.fetch_one("SELECT COUNT(*) AS n FROM simulation_logs")["n"] == 0


def test_foreign_key_blocks_orphan_logs(clean_db):
    with pytest.raises(db.DatabaseError):
        db.execute("INSERT INTO simulation_logs (session_id, demonstration_input) VALUES (99999, 'x')")


def test_parameterized_queries_treat_sql_text_as_data(clean_db):
    """Classic injection text must be stored as a harmless string, and the table must survive."""
    evil = "x'); DROP TABLE security_events; --"
    db.execute("INSERT INTO security_events (event_type, description) VALUES (%s, %s)", ("T", evil))
    row = db.fetch_one("SELECT description FROM security_events WHERE event_type = %s", ("T",))
    assert row["description"] == evil
    assert db.fetch_one("SELECT COUNT(*) AS n FROM security_events")["n"] == 1


def test_log_event_never_raises_even_when_database_is_down(test_database):
    good = db.get_config()
    db.configure(port=1)
    try:
        db.log_event("SOME_EVENT", "database is down")   # must be swallowed
    finally:
        db.configure(port=good["port"])


def test_sample_data_and_default_admin_script(clean_db):
    admin_id = initialize_db.create_default_admin()
    initialize_db.insert_sample_data(admin_id)
    assert db.fetch_one("SELECT COUNT(*) AS n FROM simulation_sessions")["n"] == 1
    assert db.fetch_one("SELECT COUNT(*) AS n FROM detection_logs")["n"] == 2
    initialize_db.insert_sample_data(admin_id)           # second call must not duplicate
    assert db.fetch_one("SELECT COUNT(*) AS n FROM simulation_sessions")["n"] == 1
