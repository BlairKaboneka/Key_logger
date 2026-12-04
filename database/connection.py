"""PostgreSQL connection handling.

Every query in the project goes through the helpers in this file, and every
helper uses *parameterized* SQL (``%s`` placeholders) so user input is never
concatenated into a query string. That is the defence against SQL injection.

Connection failures are converted into a single, friendly ``DatabaseError`` so
the GUI can show a clear message instead of crashing.
"""
from contextlib import contextmanager

import psycopg2
import psycopg2.extras

from config import settings


class DatabaseError(Exception):
    """Raised for any database problem (connection, query, constraint)."""


# Mutable copy so tests can point the app at a temporary test database.
_config = dict(settings.DB_CONFIG)


def configure(**overrides):
    """Override connection settings (used by the automated tests)."""
    _config.update(overrides)


def get_config():
    return dict(_config)


def get_connection(dbname=None):
    """Open a new connection. ``dbname`` lets scripts connect to 'postgres'."""
    cfg = dict(_config)
    if dbname:
        cfg["dbname"] = dbname
    try:
        return psycopg2.connect(connect_timeout=5, **cfg)
    except (psycopg2.OperationalError, UnicodeDecodeError) as exc:
        # UnicodeDecodeError: on some localised Windows installs psycopg2 cannot decode
        # the server's error text when the password/host/port is wrong.
        raise DatabaseError(
            "Cannot connect to PostgreSQL. Check that the service is running and "
            "that DB_HOST, DB_PORT, DB_NAME, DB_USER and DB_PASSWORD in .env are "
            f"correct.\nDetails: {str(exc).strip()}"
        ) from exc


@contextmanager
def db_cursor(commit=True, dict_rows=True):
    """Yield a cursor; commit on success, roll back on error, always close."""
    conn = get_connection()
    try:
        factory = psycopg2.extras.RealDictCursor if dict_rows else None
        with conn.cursor(cursor_factory=factory) as cur:
            yield cur
        if commit:
            conn.commit()
    except DatabaseError:
        raise
    except psycopg2.Error as exc:
        conn.rollback()
        raise DatabaseError(f"Database error: {str(exc).strip()}") from exc
    finally:
        conn.close()


def fetch_all(sql, params=None):
    """Run a SELECT and return a list of dict rows."""
    with db_cursor(commit=False) as cur:
        cur.execute(sql, params)
        return cur.fetchall()


def fetch_one(sql, params=None):
    """Run a SELECT and return one dict row (or None)."""
    with db_cursor(commit=False) as cur:
        cur.execute(sql, params)
        return cur.fetchone()


def execute(sql, params=None):
    """Run INSERT/UPDATE/DELETE and return the number of affected rows."""
    with db_cursor() as cur:
        cur.execute(sql, params)
        return cur.rowcount


def insert_returning(sql, params=None):
    """Run an INSERT ... RETURNING <id> and return the first column value."""
    with db_cursor(dict_rows=False) as cur:
        cur.execute(sql, params)
        return cur.fetchone()[0]


def check_connection():
    """Return (True, message) or (False, message). Never raises."""
    try:
        row = fetch_one("SELECT version() AS v")
        return True, row["v"].split(",")[0]
    except DatabaseError as exc:
        return False, str(exc)


def log_event(event_type, description):
    """Write a row to security_events. Failures are swallowed on purpose:
    a logging problem must never break the feature that triggered it."""
    try:
        execute(
            "INSERT INTO security_events (event_type, description) VALUES (%s, %s)",
            (event_type[:100], description),
        )
    except DatabaseError:
        pass
