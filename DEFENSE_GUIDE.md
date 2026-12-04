# How to Present and Defend This Project

## 1. Your 10-minute presentation plan

| Minutes | What to do | What to say |
|---|---|---|
| 0–1 | Title slide / the app login screen | "Keyloggers steal passwords silently. My project lets students *see* how one works safely, and *detect* suspicious activity." |
| 1–2 | Problem + objective | Theory is not enough; real keyloggers are dangerous to build; people wrongly trust process names. |
| 2–3 | Architecture diagram (README §7) | GUI → backend modules → one database door → PostgreSQL. Every query is parameterized. |
| 3–4 | pgAdmin: show the 5 tables and `administrators` | "Passwords are bcrypt hashes. No plaintext exists anywhere." |
| 4–6 | **Live demo – simulator** | Tick consent, Start, type `hello class`, point at the monitoring panel and counter, Stop. Show the row in pgAdmin. Then type `password: abc` and show it is refused. |
| 6–8 | **Live demo – detector** | Run a scan. Then run the safe demo trigger (README §14.2 step 16) and scan again. Open the explanation. Say: "name alone is never High." |
| 8–9 | Dashboard, logs, CSV export | Show filters and the exported CSV. |
| 9–10 | Limitations + future work + tests | "96 automated tests. Detection is heuristic and cannot catch everything." |

**Before you present:** run `python -m pytest`, run the manual test plan once, make sure PostgreSQL is running, log in once so the dashboard has data, close private windows/notifications, and keep pgAdmin open on `keylogger_security_db`.

## 2. The three ideas to repeat

1. **Consent boundary** – the simulator records only inside one text box of its own window, only between Start and Stop, with a visible status. It has no system-wide hook.
2. **Defence in depth** – bcrypt, parameterized SQL, input validation, secrets in `.env`, idle timeout, lockout, admin-only deletion, audit log.
3. **Honest detection** – heuristic indicators with explanations; limits are stated in the app.

## 3. Likely questions and strong answers

**Q1. Isn't a keylogger simulator itself dangerous or unethical?**
No keystroke is ever captured outside the app's own text box. Tkinter delivers a key event to a widget only while that widget has focus, and I bind to exactly one widget. There is no global hook, no background process, no network code, no hiding, and sensitive-looking text is refused when saving. Automated tests even inspect the source and fail if a hook, network or subprocess library is imported (`tests/test_simulator.py`).

**Q2. How does a *real* keylogger differ from your simulator?**
A real one hooks input system-wide (or at driver/hardware level), hides itself, persists after reboot, and exfiltrates the data. I deliberately implement none of those; I explain them in the education module instead.

**Q3. Why did you not use `pynput` or the `keyboard` library?**
Those libraries create *system-wide* hooks, which is exactly the behaviour a malicious keylogger has. Using them would break the project's ethical rule and would capture other applications' keystrokes.

**Q4. How do you store passwords?**
With bcrypt: slow, salted hashing. The same password gives different hashes (tested). The database holds only `password_hash`. Verification uses `bcrypt.checkpw`. The login error message is identical for a wrong username and a wrong password so attackers cannot discover valid usernames.

**Q5. How do you prevent SQL injection?**
Every statement uses `%s` placeholders and psycopg2 sends the values separately; there is no string concatenation of user input. Search text additionally has `%` and `_` escaped. There are tests that try injection strings in login, search, and insert.

**Q6. How does the detector work, and why can it be wrong?**
`psutil` reads normal process information (name, PID, path, command line). `classify_process()` adds points for indicators (temp-folder path +2, hook library in command line +2, double extension +2, weak name word +1, …) and maps the score to Low/Medium/High. It is heuristic: legitimate tools can trigger it (false positives) and kernel-mode, hardware or well-disguised keyloggers can evade it (false negatives). A clean scan is not proof of a clean computer, and the app says so.

**Q7. Why is a suspicious name only "Low"?**
A name is trivial to fake or to coincide with a legitimate program. Treating it as proof would be misleading. A process becomes High only when several independent indicators agree (score ≥ 4).

**Q8. Why PostgreSQL instead of SQLite?**
It is the required stack and demonstrates real relational design: foreign keys with cascade/set-null, CHECK and UNIQUE constraints, indexes, and a multi-user capable server.

**Q9. What happens if the database is down?**
`connection.py` converts connection errors into one `DatabaseError`; the GUI shows a clear message instead of crashing, and slow checks run in a worker thread so the window never freezes. `log_event()` never raises, so logging problems cannot break a feature. Tests simulate a dead database.

**Q10. How is access restricted?**
Login is required for every page; the session expires after 30 minutes of inactivity; five failed logins lock the form for 30 seconds; deleting records and creating administrators call `session.require_admin()`. The project has one role (administrator); a read-only viewer role is listed as future work.

**Q11. Why is "total processes inspected" not a column?**
The specified schema has no column for it, so each scan writes a `PROCESS_SCAN` event (`inspected=N; findings=M`) and the dashboard sums them. That keeps your five tables exactly as specified.

**Q12. How did you test it?**
96 automated pytest tests against a temporary PostgreSQL database (authentication, hashing, schema/constraints, insert/retrieve, simulation start/stop/counting, process inspection, indicator classification, logging, filters, deletion, CSV export, report generation) plus a 23-step manual plan.

**Q13. What would you improve?**
Viewer role, connection pooling, more indicators (startup entries, drivers, signatures), allow-lists to reduce false positives, PDF reports, packaging as an `.exe`.

**Q14. Could the detector detect *your own simulator*?**
It deliberately excludes its own process ID. Honestly, the simulator is not a keylogger by behaviour (no hook), so a correct detector should not flag it anyway.

## 4. Live-demo safety net

* If PostgreSQL is not running: `Start-Service postgresql-x64-16` (use the name shown by `Get-Service postgresql*`).
* If the dashboard is empty: run `python -m database.initialize_db` (adds sample rows) or do a simulation + scan live.
* If a scan finds nothing, say so calmly ("this machine is clean by these indicators, and the app reminds us that is not a guarantee") and use the safe demo trigger.
* Keep a screenshot of every page in your slides as a backup.

## 5. Be ready to show these files

`modules/simulator.py` (docstring explaining the consent boundary) · `gui/simulator_view.py` (the single `self.input.bind("<Key>", …)` line) · `modules/detector.py` (indicator list and `score_to_risk`) · `authentication/auth.py` (bcrypt, lockout, session) · `database/schema.sql` (constraints) · `database/connection.py` (parameterized helpers).
