"""Small formatting helpers shared by the GUI and modules."""
from datetime import datetime


def now():
    """Current local time without microseconds (matches PostgreSQL TIMESTAMP)."""
    return datetime.now().replace(microsecond=0)


def fmt_dt(value):
    """Format a datetime for display; None becomes a dash."""
    if value is None:
        return "-"
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M:%S")
    return str(value)


def truncate(text, length=60):
    text = "" if text is None else str(text).replace("\n", " ")
    return text if len(text) <= length else text[: length - 1] + "…"


def duration_text(start, end):
    """Human friendly duration between two datetimes."""
    if not start or not end:
        return "-"
    seconds = int((end - start).total_seconds())
    minutes, secs = divmod(seconds, 60)
    return f"{minutes}m {secs}s" if minutes else f"{secs}s"


def open_path(path):
    """Open a file or folder with the operating system's default program.
    Returns True on success. Used by the Security Reports page."""
    import os
    import subprocess
    import sys
    try:
        if sys.platform.startswith("win"):
            os.startfile(str(path))  # noqa: S606 (Windows only)
        elif sys.platform == "darwin":
            subprocess.Popen(["open", str(path)])
        else:
            subprocess.Popen(["xdg-open", str(path)])
        return True
    except Exception:
        return False
