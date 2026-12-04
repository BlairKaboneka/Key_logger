"""Activity logs: history queries, search/date filters, deletion, dashboard stats.

Every SQL statement is parameterized. Search text is escaped so that the
characters % and _ typed by the user are treated literally, not as wildcards.
"""
from authentication.auth import session
from database import connection as db


def _like(term):
    """Build a safe ILIKE pattern from user text."""
    term = (term or "").strip()
    escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _date_clause(column, date_from, date_to, clauses, params):
    if date_from:
        clauses.append(f"{column}::date >= %s::date")
        params.append(date_from)
    if date_to:
        clauses.append(f"{column}::date <= %s::date")
        params.append(date_to)


# ------------------------------------------------------------------ histories
def simulation_history(search="", date_from="", date_to="", limit=500):
    clauses, params = [], []
    if search:
        clauses.append("(a.username ILIKE %s OR CAST(s.session_id AS TEXT) ILIKE %s "
                       "OR COALESCE(l.demonstration_input, '') ILIKE %s)")
        params += [_like(search)] * 3
    _date_clause("s.start_time", date_from, date_to, clauses, params)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = (
        "SELECT s.session_id, COALESCE(a.username, '-') AS administrator, s.start_time, "
        "s.end_time, s.total_keystrokes, COALESCE(l.demonstration_input, '') AS demonstration_input "
        "FROM simulation_sessions s "
        "LEFT JOIN administrators a ON a.admin_id = s.admin_id "
        "LEFT JOIN simulation_logs l ON l.session_id = s.session_id "
        f"{where} ORDER BY s.start_time DESC LIMIT %s"
    )
    return db.fetch_all(sql, params + [limit])


def detection_history(search="", date_from="", date_to="", risk="", limit=500):
    clauses, params = [], []
    if search:
        clauses.append("(process_name ILIKE %s OR detection_reason ILIKE %s "
                       "OR CAST(process_id AS TEXT) ILIKE %s)")
        params += [_like(search)] * 3
    if risk and risk != "All":
        clauses.append("risk_level = %s")
        params.append(risk)
    _date_clause("detection_time", date_from, date_to, clauses, params)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = ("SELECT detection_id, process_name, process_id, risk_level, detection_reason, "
           f"detection_time FROM detection_logs {where} ORDER BY detection_time DESC LIMIT %s")
    return db.fetch_all(sql, params + [limit])


def event_history(search="", date_from="", date_to="", limit=500):
    clauses, params = [], []
    if search:
        clauses.append("(event_type ILIKE %s OR description ILIKE %s)")
        params += [_like(search)] * 2
    _date_clause("event_timestamp", date_from, date_to, clauses, params)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = ("SELECT event_id, event_type, description, event_timestamp "
           f"FROM security_events {where} ORDER BY event_timestamp DESC, event_id DESC LIMIT %s")
    return db.fetch_all(sql, params + [limit])


def latest_events(limit=8):
    return event_history(limit=limit)


# ------------------------------------------------------------------ deletion
def delete_simulation_session(session_id):
    """Delete one demonstration session (its logs go too, via ON DELETE CASCADE)."""
    session.require_admin()
    count = db.execute("DELETE FROM simulation_sessions WHERE session_id = %s", (session_id,))
    if count:
        db.log_event("RECORD_DELETED", f"Simulation session {session_id} deleted by '{session.username}'.")
    return count


def delete_detection(detection_id):
    session.require_admin()
    count = db.execute("DELETE FROM detection_logs WHERE detection_id = %s", (detection_id,))
    if count:
        db.log_event("RECORD_DELETED", f"Detection record {detection_id} deleted by '{session.username}'.")
    return count


def delete_all_demonstration_records():
    """Remove every simulation session/log. Detection logs and events are kept."""
    session.require_admin()
    count = db.execute("DELETE FROM simulation_sessions")
    db.log_event("RECORDS_CLEARED", f"All {count} simulation sessions deleted by '{session.username}'.")
    return count


# ------------------------------------------------------------------ dashboard
def dashboard_stats():
    """All numbers shown on the dashboard in one dictionary."""
    sims = db.fetch_one("SELECT COUNT(*) AS n, COALESCE(SUM(total_keystrokes), 0) AS k "
                        "FROM simulation_sessions")
    inspected = db.fetch_one(
        "SELECT COALESCE(SUM(NULLIF(substring(description from 'inspected=([0-9]+)'), '')::int), 0) AS n "
        "FROM security_events WHERE event_type = 'PROCESS_SCAN'")
    by_risk = {r["risk_level"]: r["n"] for r in db.fetch_all(
        "SELECT risk_level, COUNT(*) AS n FROM detection_logs GROUP BY risk_level")}
    per_day = db.fetch_all(
        "SELECT start_time::date AS day, COALESCE(SUM(total_keystrokes), 0) AS keystrokes "
        "FROM simulation_sessions WHERE start_time >= CURRENT_DATE - INTERVAL '6 days' "
        "GROUP BY day ORDER BY day")
    return {
        "sessions": sims["n"],
        "keystrokes": int(sims["k"]),
        "processes_inspected": int(inspected["n"]),
        "indicators": sum(by_risk.values()),
        "by_risk": {"Low": by_risk.get("Low", 0), "Medium": by_risk.get("Medium", 0),
                    "High": by_risk.get("High", 0)},
        "per_day": per_day,
    }
