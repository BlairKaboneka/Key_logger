"""Shared pytest fixtures.

The tests NEVER touch your real database. They create a separate, temporary
database called keylogger_security_test_db, build the schema in it, and drop
it when the test run ends. If PostgreSQL is not reachable, the tests that need
it are SKIPPED (with the reason) instead of failing; pure-logic tests still run.
"""
import os
import sys
from pathlib import Path

# Make the project importable and keep password hashing fast during tests.
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ["BCRYPT_ROUNDS"] = "4"

import pytest  # noqa: E402

from authentication import auth  # noqa: E402
from database import connection as db  # noqa: E402
from database import initialize_db  # noqa: E402

TEST_DB = "keylogger_security_test_db"
TABLES = "simulation_logs, simulation_sessions, detection_logs, security_events, administrators"
TEST_PASSWORD = "Test@12345"


@pytest.fixture(scope="session")
def test_database():
    """Create the temporary test database once per test run."""
    original = db.get_config()["dbname"]
    db.configure(dbname=TEST_DB)
    try:
        initialize_db.create_database_if_missing()
        initialize_db.create_tables()
    except db.DatabaseError as exc:
        db.configure(dbname=original)
        pytest.skip(f"PostgreSQL is not available for database tests: {exc}")
    yield TEST_DB
    # ---- teardown: drop the temporary database
    db.configure(dbname=original)
    conn = db.get_connection(dbname="postgres")
    conn.autocommit = True
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                        "WHERE datname = %s AND pid <> pg_backend_pid()", (TEST_DB,))
            cur.execute(f'DROP DATABASE IF EXISTS "{TEST_DB}"')
    finally:
        conn.close()


@pytest.fixture
def clean_db(test_database):
    """Empty every table before a test and reset the in-memory login state."""
    db.execute(f"TRUNCATE {TABLES} RESTART IDENTITY CASCADE")
    auth.session.clear()
    auth.reset_throttle()
    yield
    auth.session.clear()
    auth.reset_throttle()


@pytest.fixture
def admin_user(clean_db):
    """A ready-made administrator row (inserted directly, not through the GUI path)."""
    admin_id = db.insert_returning(
        "INSERT INTO administrators (username, password_hash) VALUES (%s, %s) RETURNING admin_id",
        ("tester", auth.hash_password(TEST_PASSWORD)))
    return {"admin_id": admin_id, "username": "tester", "password": TEST_PASSWORD}


@pytest.fixture
def logged_in(admin_user):
    auth.login(admin_user["username"], admin_user["password"])
    return admin_user
