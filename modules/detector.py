"""Keylogger DETECTION module (the "defence side").

This is a *heuristic* scanner. It looks at transparent, non-invasive
indicators that security tools commonly use, adds up a score, and maps the
score to Low / Medium / High. It does NOT read memory, hook APIs, or touch any
keyboard data.

Honest limitations (also shown in the GUI):
  * A process name alone is NEVER treated as proof of malware.
  * A clean scan does not prove the computer is clean; kernel-mode, hardware
    and well-disguised keyloggers can evade this kind of check.
  * Legitimate software (macro tools, accessibility tools, game overlays,
    remote-support tools) can trigger indicators - these are false positives
    to be investigated, not verdicts.
"""
from dataclasses import dataclass, field

from database import connection as db
from modules import process_monitor

HEURISTIC_NOTE = (
    "Process-based detection is heuristic. An indicator means 'worth a closer look', "
    "not 'this is malware'. A scan with no findings cannot guarantee that no keylogger "
    "is present."
)

# Weak signal: words commonly found in monitoring tools. Never enough on its own.
NAME_KEYWORDS = ("keylog", "keyhook", "keysniff", "keyspy", "logkeys", "kidlogger",
                 "spy", "sniff", "stealth", "refog", "ardamax", "spyrix")

# Folders where programs are normally NOT installed from.
TEMP_MARKERS = ("/temp/", "/tmp/", "appdata/local/temp", "/downloads/",
                "$recycle.bin", "/users/public/", "/windows/temp/")
ROAMING_MARKERS = ("appdata/roaming",)

# Command-line text that indicates a script using keyboard-hooking libraries.
HOOK_LIBRARY_MARKERS = ("pynput", "pyhook", "pyxhook", "setwindowshookex",
                        "getasynckeystate", "import keyboard", "keyboard.hook")

INTERPRETERS = ("python.exe", "pythonw.exe", "python", "python3", "powershell.exe",
                "wscript.exe", "cscript.exe", "node.exe", "node")

# Executables that normally have a double extension only in malware.
BAD_EXTENSIONS = (".pdf.exe", ".doc.exe", ".docx.exe", ".jpg.exe", ".png.exe",
                  ".txt.exe", ".xls.exe", ".pdf.scr")

LEVELS = ("Low", "Medium", "High")


@dataclass
class Finding:
    """One flagged process."""
    pid: int
    name: str
    score: int
    risk_level: str
    reasons: list = field(default_factory=list)
    exe: str = ""

    @property
    def explanation(self):
        return " | ".join(self.reasons)


def _norm(path):
    return (path or "").replace("\\", "/").lower()


def score_to_risk(score):
    """Map an indicator score to a risk level (0 means no finding)."""
    if score <= 0:
        return None
    if score == 1:
        return "Low"
    if score <= 3:
        return "Medium"
    return "High"


def classify_process(proc):
    """Evaluate ONE process dict (from process_monitor) and return a Finding or None.

    This is a pure function with no side effects, so it is easy to unit-test.
    """
    name = proc.get("name", "")
    name_l = name.lower()
    path = _norm(proc.get("exe"))
    cmd = (proc.get("cmdline") or "").lower()

    score, reasons = 0, []

    if any(k in name_l for k in NAME_KEYWORDS):
        score += 1
        reasons.append("Name contains a monitoring-related word (weak indicator: a name alone proves nothing).")

    if path and any(m in path for m in TEMP_MARKERS):
        score += 2
        reasons.append("Runs from a temporary/download folder; installed software normally does not.")
    elif path and any(m in path for m in ROAMING_MARKERS):
        score += 1
        reasons.append("Runs from the user's AppData\\Roaming folder, a common place for persistence.")

    if any(name_l.endswith(ext) for ext in BAD_EXTENSIONS):
        score += 2
        reasons.append("Double file extension (e.g. .pdf.exe) is a typical disguise technique.")

    if cmd and any(m in cmd for m in HOOK_LIBRARY_MARKERS):
        score += 2
        reasons.append("Command line references a keyboard-hooking library or API.")

    if name_l in INTERPRETERS and path and any(m in path for m in TEMP_MARKERS):
        score += 1
        reasons.append("A scripting interpreter is running from a temporary location.")

    risk = score_to_risk(score)
    if risk is None:
        return None
    return Finding(pid=proc["pid"], name=name, score=score, risk_level=risk,
                   reasons=reasons, exe=proc.get("exe", ""))


def scan(processes=None):
    """Inspect processes and return (total_inspected, findings sorted by risk)."""
    processes = process_monitor.list_processes() if processes is None else processes
    me = process_monitor.own_pid()
    findings = []
    inspected = 0
    for proc in processes:
        if proc["pid"] == me:
            continue  # never report ourselves
        inspected += 1
        finding = classify_process(proc)
        if finding:
            findings.append(finding)
    findings.sort(key=lambda f: (-f.score, f.name.lower()))
    return inspected, findings


def save_findings(findings, inspected):
    """Persist findings to detection_logs and a summary row to security_events.

    The summary uses the fixed text 'inspected=N; findings=M' so the dashboard
    can add up the total number of processes inspected over time.
    """
    for f in findings:
        db.execute(
            "INSERT INTO detection_logs (process_name, process_id, detection_reason, risk_level) "
            "VALUES (%s, %s, %s, %s)",
            (f.name[:255], f.pid, f.explanation, f.risk_level),
        )
    db.log_event("PROCESS_SCAN", f"inspected={inspected}; findings={len(findings)}")
    return len(findings)


def run_detection(save=True):
    """Convenience wrapper: scan, optionally save, return a result dict."""
    inspected, findings = scan()
    if save:
        save_findings(findings, inspected)
    counts = {level: sum(1 for f in findings if f.risk_level == level) for level in LEVELS}
    return {"inspected": inspected, "findings": findings, "counts": counts}
