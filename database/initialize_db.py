"""Database initialisation script.

Run from the project root:

    python -m database.initialize_db            # create DB + tables + admin + sample data
    python -m database.initialize_db --no-sample  # same, but without sample rows

What it does
  1. Connects to the default 'postgres' database and creates
     keylogger_security_db if it does not exist.
  2. Runs database/schema.sql (tables, constraints, indexes).
  3. Creates the default administrator (password hashed with bcrypt).
  4. Optionally inserts a few harmless sample rows for testing.
"""
import sys
from datetime import datetime, timedelta
from pathlib import Path

import psycopg2
from psycopg2 import sql

from authentication.auth import hash_password
from config import settings
from database import connection as db

SCHEMA_FILE = Path(__file__).with_name("schema.sql")


def create_database_if_missing():
    """CREATE DATABASE cannot run inside a transaction, hence autocommit."""
    name = db.get_config()["dbname"]
    conn = db.get_connection(dbname="postgres")
    conn.autocommit = True
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT 1 FROM pg_database WHERE datname = %s", (name,))
            if cur.fetchone():
                print(f"[OK] Database '{name}' already exists.")
            else:
                cur.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
                print(f"[OK] Database '{name}' created.")
    finally:
        conn.close()


def create_tables():
    ddl = SCHEMA_FILE.read_text(encoding="utf-8")
    conn = db.get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(ddl)
        conn.commit()
    except psycopg2.Error as exc:
        conn.rollback()
        raise db.DatabaseError(f"Could not create tables: {exc}") from exc
    finally:
        conn.close()
    print("[OK] Tables and indexes are ready.")


def create_default_admin():
    username = settings.DEFAULT_ADMIN_USERNAME
    if db.fetch_one("SELECT 1 FROM administrators WHERE username = %s", (username,)):
        print(f"[OK] Administrator '{username}' already exists.")
        return db.fetch_one("SELECT admin_id FROM administrators WHERE username = %s",
                            (username,))["admin_id"]
    admin_id = db.insert_returning(
        "INSERT INTO administrators (username, password_hash) VALUES (%s, %s) RETURNING admin_id",
        (username, hash_password(settings.DEFAULT_ADMIN_PASSWORD)),
    )
    print(f"[OK] Administrator '{username}' created (change the password after first login).")
    return admin_id


def insert_sample_data(admin_id):
    """Harmless sample rows so the dashboard and logs are not empty."""
    if db.fetch_one("SELECT 1 FROM simulation_sessions LIMIT 1"):
        print("[OK] Sample data skipped (data already present).")
        return
    start = datetime.now().replace(microsecond=0) - timedelta(hours=2)
    session_id = db.insert_returning(
        "INSERT INTO simulation_sessions (admin_id, start_time, end_time, total_keystrokes) "
        "VALUES (%s, %s, %s, %s) RETURNING session_id",
        (admin_id, start, start + timedelta(minutes=3), 43),
    )
    db.execute(
        "INSERT INTO simulation_logs (session_id, demonstration_input, timestamp) VALUES (%s, %s, %s)",
        (session_id, "The quick brown fox jumps over the lazy dog.", start + timedelta(minutes=3)),
    )
    samples = [
        ("sample_editor.exe", 4120, "Sample: running from a user temp folder (illustrative only).", "Low"),
        ("sample_hooker.exe", 5532, "Sample: several heuristic indicators together (illustrative only).", "Medium"),
    ]
    for name, pid, reason, risk in samples:
        db.execute(
            "INSERT INTO detection_logs (process_name, process_id, detection_reason, risk_level) "
            "VALUES (%s, %s, %s, %s)", (name, pid, reason, risk))
    db.log_event("SAMPLE_DATA", "Sample data was inserted for testing.")
    print("[OK] Sample data inserted.")


def initialize(with_sample=True):
    create_database_if_missing()
    create_tables()
    admin_id = create_default_admin()
    if with_sample:
        insert_sample_data(admin_id)


if __name__ == "__main__":
    try:
        initialize(with_sample="--no-sample" not in sys.argv)
        print("\nDatabase initialisation finished successfully.")
    except db.DatabaseError as exc:
        print(f"\n[ERROR] {exc}")
        sys.exit(1)
