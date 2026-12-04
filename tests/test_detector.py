"""Tests: process inspection and suspicious-indicator classification."""
import os

from database import connection as db
from modules import activity_logs, detector, process_monitor


def proc(name="notepad.exe", pid=100, exe="C:/Windows/System32/notepad.exe", cmdline=""):
    return {"pid": pid, "name": name, "exe": exe, "cmdline": cmdline, "username": "u",
            "started": "", "memory_mb": 1.0, "status": "running", "ppid": 1}


# ------------------------------------------------------ classification (pure logic)
def test_normal_program_is_not_flagged():
    assert detector.classify_process(proc()) is None


def test_name_alone_is_never_more_than_low_risk():
    finding = detector.classify_process(proc(name="keylogger_pro.exe", exe="C:/Program Files/Tool/k.exe"))
    assert finding is not None
    assert finding.risk_level == "Low"
    assert "name alone proves nothing" in finding.explanation


def test_temp_folder_is_medium():
    finding = detector.classify_process(proc(name="updater.exe", exe="C:/Users/me/AppData/Local/Temp/updater.exe"))
    assert finding.risk_level == "Medium"
    assert "temporary" in finding.explanation.lower()


def test_hook_library_in_command_line_is_flagged():
    finding = detector.classify_process(proc(name="python.exe", exe="C:/Python/python.exe",
                                             cmdline="python.exe -c import pynput"))
    assert finding is not None and "keyboard-hooking" in finding.explanation


def test_double_extension_is_flagged():
    finding = detector.classify_process(proc(name="invoice.pdf.exe", exe="C:/Program Files/x/invoice.pdf.exe"))
    assert finding is not None and "Double file extension" in finding.explanation


def test_several_indicators_together_become_high():
    finding = detector.classify_process(proc(name="keylog_helper.pdf.exe",
                                             exe="C:/Users/me/Downloads/keylog_helper.pdf.exe",
                                             cmdline="keylog_helper.pdf.exe pynput"))
    assert finding.risk_level == "High"
    assert len(finding.reasons) >= 3


def test_score_to_risk_mapping():
    assert detector.score_to_risk(0) is None
    assert detector.score_to_risk(1) == "Low"
    assert detector.score_to_risk(2) == "Medium" and detector.score_to_risk(3) == "Medium"
    assert detector.score_to_risk(4) == "High" and detector.score_to_risk(9) == "High"


def test_every_finding_has_an_explanation():
    samples = [proc(name="spy.exe"), proc(exe="C:/Temp/a.exe"), proc(cmdline="x pyhook")]
    for sample in samples:
        finding = detector.classify_process(sample)
        assert finding and finding.reasons and finding.explanation


def test_heuristic_disclaimer_is_present():
    assert "heuristic" in detector.HEURISTIC_NOTE.lower()
    assert "cannot guarantee" in detector.HEURISTIC_NOTE.lower()


def test_scan_excludes_own_process_and_sorts_by_score():
    processes = [proc(name="spy.exe", pid=1),                                   # Low (1)
                 proc(name="evil.exe", pid=2, exe="C:/Temp/evil.exe"),          # Medium (2)
                 proc(name="keylog.exe", pid=os.getpid(), exe="C:/Temp/keylog.exe"),  # our own PID
                 proc(name="notepad.exe", pid=3)]                                # clean
    inspected, findings = detector.scan(processes)
    assert inspected == 3                                  # own process is not counted
    assert [f.pid for f in findings] == [2, 1]             # highest score first
    assert all(f.pid != os.getpid() for f in findings)


# ---------------------------------------------------- real process inspection (psutil)
def test_process_listing_returns_names_and_pids():
    processes = process_monitor.list_processes()
    assert len(processes) > 0
    first = processes[0]
    assert isinstance(first["pid"], int) and first["name"]
    assert os.getpid() in {p["pid"] for p in processes}


def test_process_search_filters_by_name_pid_and_path():
    data = [proc(name="Alpha.exe", pid=11, exe="C:/a/Alpha.exe"), proc(name="beta.exe", pid=222, exe="D:/b/beta.exe")]
    assert [p["pid"] for p in process_monitor.search_processes(data, "alpha")] == [11]
    assert [p["pid"] for p in process_monitor.search_processes(data, "222")] == [222]
    assert [p["pid"] for p in process_monitor.search_processes(data, "d:/b")] == [222]
    assert len(process_monitor.search_processes(data, "")) == 2


def test_live_scan_returns_expected_structure():
    result = detector.run_detection(save=False)
    assert result["inspected"] > 0
    assert set(result["counts"]) == {"Low", "Medium", "High"}


# ------------------------------------------------------------ saving to PostgreSQL
def test_findings_are_saved_to_database(clean_db):
    _, findings = detector.scan([proc(name="spy.exe", pid=7), proc(name="x.exe", pid=8, exe="C:/Temp/x.exe")])
    assert detector.save_findings(findings, inspected=2) == 2
    rows = db.fetch_all("SELECT process_name, process_id, risk_level, detection_reason FROM detection_logs "
                        "ORDER BY process_id")
    assert [r["process_id"] for r in rows] == [7, 8]
    assert {r["risk_level"] for r in rows} == {"Low", "Medium"}
    assert all(r["detection_reason"] for r in rows)


def test_total_processes_inspected_accumulates_across_scans(clean_db):
    detector.save_findings([], inspected=40)
    detector.save_findings([], inspected=2)
    assert activity_logs.dashboard_stats()["processes_inspected"] == 42


def test_run_detection_saves_when_asked(clean_db):
    result = detector.run_detection(save=True)
    assert db.fetch_one("SELECT COUNT(*) AS n FROM detection_logs")["n"] == len(result["findings"])
    assert db.fetch_one("SELECT 1 FROM security_events WHERE event_type = 'PROCESS_SCAN'")
