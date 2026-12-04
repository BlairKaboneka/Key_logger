"""Security report generation (CSV export + a readable text summary)."""
import csv
from pathlib import Path

from config import settings
from modules import activity_logs
from utils.helpers import fmt_dt, now

REPORT_TYPES = {
    "Simulation history": "simulation",
    "Detection history": "detection",
    "Security events": "events",
}


def _safe_cell(value):
    """Neutralise CSV/Excel formula injection: a cell starting with = + - @
    would be executed as a formula when opened in Excel."""
    text = fmt_dt(value) if value is not None else ""
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def export_csv(rows, path):
    """Write a list of dict rows to ``path``. Returns the Path written."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    columns = list(rows[0].keys()) if rows else ["no_data"]
    with open(path, "w", newline="", encoding="utf-8-sig") as handle:  # utf-8-sig: Excel friendly
        writer = csv.writer(handle)
        writer.writerow(columns)
        for row in rows:
            writer.writerow([_safe_cell(row[c]) for c in columns])
    return path


def _rows_for(kind, search="", date_from="", date_to=""):
    if kind == "simulation":
        return activity_logs.simulation_history(search, date_from, date_to, limit=100000)
    if kind == "detection":
        return activity_logs.detection_history(search, date_from, date_to, limit=100000)
    if kind == "events":
        return activity_logs.event_history(search, date_from, date_to, limit=100000)
    raise ValueError(f"Unknown report type: {kind}")


def generate_csv_report(kind, search="", date_from="", date_to="", directory=None):
    """Export one report type to reports/<kind>_<timestamp>.csv and return the path."""
    rows = _rows_for(kind, search, date_from, date_to)
    directory = Path(directory) if directory else settings.REPORTS_DIR
    stamp = now().strftime("%Y%m%d_%H%M%S")
    path = export_csv(rows, directory / f"{kind}_report_{stamp}.csv")
    return path, len(rows)


def build_summary_text():
    """Plain-text security summary suitable for display or printing."""
    stats = activity_logs.dashboard_stats()
    risk = stats["by_risk"]
    lines = [
        "KEYLOGGER SECURITY REPORT",
        f"Generated: {fmt_dt(now())}",
        "=" * 46,
        f"Simulation sessions ........ {stats['sessions']}",
        f"Demonstration keystrokes ... {stats['keystrokes']}",
        f"Processes inspected ........ {stats['processes_inspected']}",
        f"Suspicious indicators ...... {stats['indicators']}",
        f"   High ................... {risk['High']}",
        f"   Medium ................. {risk['Medium']}",
        f"   Low .................... {risk['Low']}",
        "",
        "Latest security events:",
    ]
    events = activity_logs.latest_events(10)
    if events:
        for e in events:
            lines.append(f"  [{fmt_dt(e['event_timestamp'])}] {e['event_type']}: {e['description']}")
    else:
        lines.append("  (none)")
    lines += ["", "Note: detection is heuristic; a clean result does not prove a system is clean."]
    return "\n".join(lines)


def save_summary_report(directory=None):
    directory = Path(directory) if directory else settings.REPORTS_DIR
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"security_summary_{now().strftime('%Y%m%d_%H%M%S')}.txt"
    path.write_text(build_summary_text(), encoding="utf-8")
    return path
