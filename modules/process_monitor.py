"""Process Monitor - transparent, read-only inspection of running processes.

Uses psutil to read ordinary, documented process attributes (name, PID, path,
owner, memory, start time). It does not inject into processes, read their
memory, or capture any input. Processes we are not allowed to inspect are
skipped gracefully (this is normal on Windows without administrator rights).
"""
import os
from datetime import datetime

import psutil

_ATTRS = ["pid", "name", "exe", "username", "cmdline", "create_time",
          "memory_info", "status", "ppid"]


def list_processes():
    """Return a list of dicts describing every process we may inspect."""
    results = []
    for proc in psutil.process_iter(attrs=_ATTRS, ad_value=None):
        try:
            info = proc.info
            mem = info.get("memory_info")
            created = info.get("create_time")
            results.append({
                "pid": info["pid"],
                "name": info.get("name") or "(unknown)",
                "exe": info.get("exe") or "",
                "username": info.get("username") or "",
                "cmdline": " ".join(info.get("cmdline") or []),
                "started": datetime.fromtimestamp(created).strftime("%Y-%m-%d %H:%M:%S")
                if created else "",
                "memory_mb": round(mem.rss / (1024 * 1024), 1) if mem else 0.0,
                "status": info.get("status") or "",
                "ppid": info.get("ppid"),
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue  # process ended or is protected - skip it
    return results


def search_processes(processes, term):
    """Case-insensitive filter by name, PID or path."""
    term = (term or "").strip().lower()
    if not term:
        return processes
    return [p for p in processes
            if term in p["name"].lower() or term in str(p["pid"]) or term in p["exe"].lower()]


def own_pid():
    """PID of this application (the detector never flags itself)."""
    return os.getpid()
