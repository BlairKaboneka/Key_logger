"""Keylogger DETECTION page (Module C): run a heuristic scan and explain every finding."""
import customtkinter as ctk

from config.settings import COLORS
from database import connection as db
from gui.widgets import DataTable, PageHeader, StatCard, font, primary_button, risk_color, run_async
from modules import detector
from utils.helpers import fmt_dt, now

ADVICE = {
    "Low": "Low risk: usually a false positive. Confirm you recognise the program and its publisher.",
    "Medium": "Medium risk: check where the file is stored, who published it and whether you installed it. "
              "Scan it with your antivirus before deciding anything.",
    "High": "High risk: several independent indicators agree. Run a full antivirus / endpoint scan, "
            "disconnect from the network if you suspect infection, and change important passwords "
            "from a different, clean device.",
}


class DetectionView(ctk.CTkFrame):
    def __init__(self, parent, app):
        super().__init__(parent, fg_color="transparent")
        self.app = app
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(4, weight=1)

        PageHeader(self, "Keylogger Detection",
                   "Inspects running processes with transparent, read-only indicators and explains every "
                   "finding. Results are saved to PostgreSQL."
                   ).grid(row=0, column=0, sticky="w", pady=(0, 10))

        note = ctk.CTkFrame(self, fg_color="#2a2110", border_width=1, border_color=COLORS["medium"], corner_radius=8)
        note.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        ctk.CTkLabel(note, text="ℹ  " + detector.HEURISTIC_NOTE, font=font(12), text_color=COLORS["medium"],
                     wraplength=1000, justify="left").pack(anchor="w", padx=12, pady=8)

        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.grid(row=2, column=0, sticky="ew", pady=(0, 10))
        self.scan_btn = primary_button(bar, "🔍  Run Detection Scan", self.scan, width=200)
        self.scan_btn.pack(side="left")
        self.progress = ctk.CTkProgressBar(bar, width=160, mode="indeterminate", progress_color=COLORS["accent"])
        self.status = ctk.CTkLabel(bar, text="No scan has been run in this session.", font=font(12),
                                   text_color=COLORS["muted"])
        self.status.pack(side="left", padx=14)

        cards = ctk.CTkFrame(self, fg_color="transparent")
        cards.grid(row=3, column=0, sticky="ew", pady=(0, 10))
        cards.grid_columnconfigure((0, 1, 2, 3, 4), weight=1, uniform="c")
        self.cards = {
            "inspected": StatCard(cards, "Processes inspected", "0", COLORS["accent"]),
            "findings": StatCard(cards, "Processes with indicators", "0", COLORS["text"]),
            "High": StatCard(cards, "High risk", "0", risk_color("High")),
            "Medium": StatCard(cards, "Medium risk", "0", risk_color("Medium")),
            "Low": StatCard(cards, "Low risk", "0", risk_color("Low")),
        }
        for i, card in enumerate(self.cards.values()):
            card.grid(row=0, column=i, sticky="ew", padx=(0 if i == 0 else 6, 0 if i == 4 else 6))

        split = ctk.CTkFrame(self, fg_color="transparent")
        split.grid(row=4, column=0, sticky="nsew")
        split.grid_columnconfigure(0, weight=3)
        split.grid_columnconfigure(1, weight=2)
        split.grid_rowconfigure(0, weight=1)

        self.table = DataTable(split, [("time", "Detected", 155), ("pid", "PID", 60),
                                       ("name", "Process", 150), ("risk_level", "Risk", 70),
                                       ("score", "Score", 50), ("summary", "Indicators", 300)],
                               tag_fn=lambda r: r["risk_level"])
        self.table.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        self.table.on_select(self._show_details)

        self.details = ctk.CTkTextbox(split, fg_color=COLORS["card"], text_color=COLORS["text"], wrap="word",
                                      border_width=1, border_color=COLORS["border"], font=font(12))
        self.details.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        self._set_details("Run a scan, then select a row to read why the process was flagged.")

    def on_show(self):
        pass

    def on_hide(self):
        pass

    # ----------------------------------------------------------------- actions
    def _set_details(self, text):
        self.details.configure(state="normal")
        self.details.delete("1.0", "end")
        self.details.insert("1.0", text)
        self.details.configure(state="disabled")

    def scan(self):
        self.scan_btn.configure(state="disabled", text="Scanning…")
        self.progress.pack(side="left", padx=(14, 0))
        self.progress.start()
        self.status.configure(text="Inspecting running processes…", text_color=COLORS["muted"])
        run_async(self, lambda: detector.run_detection(save=False), self._scanned)

    def _scanned(self, result, error):
        self.progress.stop()
        self.progress.pack_forget()
        self.scan_btn.configure(state="normal", text="🔍  Run Detection Scan")
        if error is not None:
            self.status.configure(text=f"Scan failed: {error}", text_color=COLORS["high"])
            return
        findings, inspected, counts = result["findings"], result["inspected"], result["counts"]
        stamp = now()
        self.cards["inspected"].set(inspected)
        self.cards["findings"].set(len(findings))
        for level in ("High", "Medium", "Low"):
            self.cards[level].set(counts[level])
        rows = [{"time": stamp, "pid": f.pid, "name": f.name, "risk_level": f.risk_level,
                 "score": f.score, "summary": f.explanation, "finding": f} for f in findings]
        self.table.load(rows)

        # Save the report to PostgreSQL (detection_logs + a PROCESS_SCAN security event).
        try:
            detector.save_findings(findings, inspected)
            saved = f"Report saved to PostgreSQL ({len(findings)} finding(s))."
            colour = COLORS["low"]
        except db.DatabaseError as exc:
            saved, colour = f"Scan finished but the report could not be saved: {exc}", COLORS["high"]
        self.status.configure(text=f"Scan completed {fmt_dt(stamp)}. {saved}", text_color=colour)

        if findings:
            self._set_details("Select a row to read the explanation for each indicator.")
        else:
            self._set_details("No indicators were found among the inspected processes.\n\n"
                              "This does NOT prove the computer is free of keyloggers: kernel-level, "
                              "hardware and well-disguised keyloggers can evade process-based checks. "
                              "Keep your antivirus / endpoint protection active.")

    def _show_details(self, row):
        if not row:
            return
        f = row["finding"]
        lines = [f"Process: {f.name}   (PID {f.pid})",
                 f"Risk level: {f.risk_level}   ·   Indicator score: {f.score}",
                 f"Path: {f.exe or 'not readable'}",
                 f"Detected: {fmt_dt(row['time'])}", "", "Why it was flagged:"]
        lines += [f"  • {reason}" for reason in f.reasons]
        lines += ["", ADVICE[f.risk_level], "",
                  "Remember: this is a heuristic indicator, not a verdict."]
        self._set_details("\n".join(lines))
