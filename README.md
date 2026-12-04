# Design and Implementation of a Python-Based Keylogger Simulation and Detection System for Cybersecurity Education

A Python desktop application (CustomTkinter + PostgreSQL) that **demonstrates how a keylogger records input** (safely, consent-based, inside one text box only) and **how suspicious keylogger-related activity can be detected** (transparent, heuristic process inspection).

> **Safety first.** The simulator never captures keystrokes outside its own text box, never runs hidden, never installs itself, never stores credentials and never sends anything over a network. The detector is read-only and heuristic.

**Contents**
1. Project introduction · 2. Problem statement · 3. Main objective · 4. Specific objectives · 5. Scope · 6. System requirements · 7. System architecture · 8. Database design · 9. Database tables explained · 10. Python modules explained · 11. Installation guide · 12. Configuration guide · 13. Running instructions · 14. Testing procedures · 15. Expected results · 16. Limitations · 17. Future improvements · Appendix A: Troubleshooting · Appendix B: SQL for pgAdmin 4 · Appendix C: Project structure


---

## 1. Project introduction

Keyloggers are one of the oldest and most effective ways of stealing passwords and private data. Students usually hear about them in theory only. This project gives a **controlled laboratory** where a student can (a) *see* what a keylogger records, (b) *scan* a computer for suspicious indicators and (c) *read* ten short lessons on how keyloggers work and how to prevent them. All results are stored in a PostgreSQL database and shown on a dark, professional security dashboard.

## 2. Problem statement

* Keylogging attacks are common, but learners rarely get a **safe** way to observe the mechanism.
* Real keylogger code is dangerous to write and share, so educational material tends to be purely theoretical.
* Users and junior administrators often do not know what to look for when they suspect a keylogger, and may wrongly believe that a "suspicious name" proves infection.

## 3. Main objective

To design and implement a complete, secure, database-backed desktop application that teaches how keyloggers operate and how they can be detected, without ever performing covert or system-wide keystroke collection.

## 4. Specific objectives

1. Implement secure administrator authentication (bcrypt, session timeout, brute-force lockout).
2. Build a consent-based keystroke **simulator** limited to one application text box.
3. Build a **detector** that inspects running processes with transparent indicators, explains every finding and assigns Low / Medium / High risk.
4. Store users, simulations, detections and security events in PostgreSQL with keys, constraints and indexes.
5. Provide a dashboard, searchable/filterable logs, CSV export and security reports.
6. Provide a cybersecurity education section (10 lessons).
7. Verify the system with automated tests (96 tests) and a manual test plan.

## 5. Scope

**In scope:** Windows 11 desktop app (also runs on Linux/macOS for development), PostgreSQL storage, one administrator role, in-app simulation, process-based heuristic detection, reports, education.

**Out of scope (by design):** system-wide or background keystroke capture, network transmission, stealth/persistence features, kernel drivers, hardware-keylogger detection, blocking or killing processes, machine-learning detection.

## 6. System requirements

| Item | Requirement |
|---|---|
| OS | Windows 11 (developed for), Windows 10 also works |
| Python | 3.10 or newer (3.12 / 3.13 tested). Install from python.org and **keep "tcl/tk and IDLE" ticked** |
| Database | PostgreSQL 14 or newer + pgAdmin 4 (both in the EDB installer) |
| Editor | Visual Studio Code (recommended) |
| Python packages | customtkinter, psycopg2-binary, bcrypt, psutil, python-dotenv, pytest (see `requirements.txt`) |
| Screen | 1100 × 700 or larger |

## 7. System architecture

```
┌──────────────────────────── GUI layer (CustomTkinter) ────────────────────────────┐
│ login · dashboard · simulator_view · detection_view · process_view · logs_view     │
│ reports_view · education_view · settings_view          (+ shared widgets.py)       │
└───────────────┬───────────────────────────────────────────────┬────────────────────┘
                │ calls                                         │ calls
┌───────────────▼──────────────────── Backend (pure Python) ────▼────────────────────┐
│ authentication/auth.py     modules/simulator.py      modules/detector.py            │
│ modules/process_monitor.py modules/activity_logs.py  modules/report_generator.py    │
│ utils/validators.py        utils/helpers.py          config/settings.py             │
└───────────────┬────────────────────────────────────────────────────────────────────┘
                │ parameterized SQL only
┌───────────────▼────────────────────────────────────────────────────────────────────┐
│ database/connection.py  →  PostgreSQL  keylogger_security_db                         │
└──────────────────────────────────────────────────────────────────────────────────────┘
```

Design rules that make it easy to defend:

* **Separation of concerns** – the GUI never contains SQL or detection logic; backend modules never import the GUI. That is why logic can be unit-tested without opening a window.
* **One database door** – every query goes through `database/connection.py`, which uses `%s` parameters, commits/rolls back automatically and converts connection failures into one friendly `DatabaseError`.
* **Responsive UI** – slow work (login, database checks, process scans) runs in a worker thread via `run_async`, and results are delivered back on the Tk thread.

**Application workflow:** `main.py` → login → dashboard → simulator (start, type, stop → saved) → detection (scan → saved) → activity logs → reports.

## 8. Database design

Database name: **`keylogger_security_db`** (created by the initialisation script or by the SQL in Appendix B).

```
administrators 1 ───< simulation_sessions 1 ───< simulation_logs
  (admin_id PK)         (session_id PK, admin_id FK)   (log_id PK, session_id FK, ON DELETE CASCADE)

detection_logs      (independent: one row per flagged process per scan)
security_events     (independent: audit trail of everything important)
```

Constraints and indexes (all in `database/schema.sql`):

* `administrators.username` UNIQUE, at least 3 characters.
* `simulation_sessions`: `total_keystrokes >= 0`; `end_time` must not be before `start_time`; `admin_id` FK is `ON DELETE SET NULL`.
* `simulation_logs.session_id` FK `ON DELETE CASCADE` (deleting a session deletes its stored text).
* `detection_logs.risk_level` CHECK in (`Low`, `Medium`, `High`).
* 9 indexes on foreign keys, timestamps, risk level, process name and event type.

## 9. Explanation of each database table

| Table | Purpose | Key columns |
|---|---|---|
| `administrators` | Accounts that may log in. Stores **only a bcrypt hash**, never the password. | `admin_id`, `username` (unique), `password_hash`, `created_at` |
| `simulation_sessions` | One row per Start→Stop simulation. | `session_id`, `admin_id`, `start_time`, `end_time`, `total_keystrokes` |
| `simulation_logs` | The harmless demonstration text of a session (only stored if it passes the sensitive-data check). | `log_id`, `session_id`, `demonstration_input`, `timestamp` |
| `detection_logs` | One row per flagged process per scan, with the explanation. | `detection_id`, `process_name`, `process_id`, `detection_reason`, `risk_level`, `detection_time` |
| `security_events` | Audit trail: logins, failed logins, simulation start/stop, scans, deletions, exports. | `event_id`, `event_type`, `description`, `event_timestamp` |

Design note – **"Total processes inspected"**: the required schema has no column for it, so every scan writes a `PROCESS_SCAN` event with the text `inspected=N; findings=M`, and the dashboard adds these up. This keeps the schema exactly as specified.

## 10. Explanation of each Python module

| File | What it does |
|---|---|
| `main.py` | Entry point. Builds the window, sidebar navigation, shows login/main screens, enforces the idle-session timeout, stops and saves a running simulation on logout/close. |
| `config/settings.py` | Loads `.env`; holds DB settings, password policy, lockout and timeout values, colours. No secrets in code. |
| `database/connection.py` | Connection handling, `fetch_all / fetch_one / execute / insert_returning`, `check_connection`, `log_event`. Friendly errors. |
| `database/initialize_db.py` | Creates the database if missing, runs `schema.sql`, creates the default admin (hashed), inserts sample data. |
| `database/schema.sql` | Tables, constraints, indexes (idempotent). |
| `authentication/auth.py` | bcrypt hashing/verification, login with generic error message, lockout after 5 failures (30 s), `Session` with idle timeout, change password, create administrator, `require_admin()` guard. |
| `modules/simulator.py` | The simulation state machine: start, count keystrokes (modifier keys ignored), reconstruct text, stop & save, refuse sensitive text, clear. No GUI, no hooks, no network. |
| `modules/process_monitor.py` | Read-only process list through `psutil`; search helper. |
| `modules/detector.py` | The heuristic engine: `classify_process()` scores indicators; `scan()`, `save_findings()`, `run_detection()`. |
| `modules/activity_logs.py` | History queries with search (wildcards escaped) and date filters, authorised deletion, dashboard statistics. |
| `modules/report_generator.py` | CSV export (with spreadsheet-formula-injection protection) and the text security summary. |
| `utils/validators.py` | Username/password/date validation and the sensitive-data check. |
| `utils/helpers.py` | Time formatting, truncation, opening files/folders. |
| `gui/widgets.py` | *(addition to the suggested structure)* shared theme, stat cards, table, bar chart, async helper. |
| `gui/login.py … settings_view.py` | One file per page; see section 6 of the brief. |
| `tests/` | 96 automated tests (see section 14). |

**How detection scoring works** (open `modules/detector.py` and point at this during the defense):

| Indicator | Points |
|---|---|
| Process name contains a monitoring-related word (weak) | +1 |
| Runs from a temp / downloads / recycle-bin / public folder | +2 |
| Runs from `AppData\Roaming` | +1 |
| Double extension such as `.pdf.exe` | +2 |
| Command line mentions a keyboard-hooking library/API (`pynput`, `pyhook`, `SetWindowsHookEx`, …) | +2 |
| A scripting interpreter running from a temp folder | +1 |

Score 1 → **Low**, 2–3 → **Medium**, 4 or more → **High**. Because a name is worth only 1 point, **a name alone can never be more than Low**, and every finding shows its reasons.

---

## 11. Installation guide (Windows 11, PowerShell)

### Step 1 – Install the tools (once)
1. **Python 3.12 or 3.13** from <https://www.python.org/downloads/>. In the installer tick **"Add python.exe to PATH"** and keep **"tcl/tk and IDLE"** ticked.
2. **PostgreSQL** from <https://www.postgresql.org/download/windows/> (EDB installer). Keep **pgAdmin 4** ticked. **Write down the password** you set for the `postgres` user and keep port `5432`.
3. **Visual Studio Code** from <https://code.visualstudio.com/> and its *Python* extension.

Check in PowerShell:
```powershell
python --version
Get-Service postgresql*          # Status should be "Running"
```


### Step 2 – Virtual environment and packages
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```
If PowerShell says *"running scripts is disabled"*:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\venv\Scripts\Activate.ps1
```
Then:
```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```
In VS Code press `Ctrl+Shift+P` → **Python: Select Interpreter** → choose the one inside `venv`.

## 12. Configuration guide

Credentials are read from the `.env` file (never hard-coded). Create it from the template and edit it:
```powershell
Copy-Item .env.example .env
notepad .env
```
```ini
DB_HOST=localhost
DB_PORT=5432
DB_NAME=keylogger_security_db
DB_USER=your_postgres_user
DB_PASSWORD=YOUR_POSTGRES_PASSWORD      # <-- the password you chose at installation

DEFAULT_ADMIN_USERNAME=admin
DEFAULT_ADMIN_PASSWORD=Admin@12345      # change after first login
```
`.env` is listed in `.gitignore` so it is never uploaded to GitHub. Optional settings: `BCRYPT_ROUNDS` (default 12).

**Create the database and tables, the default administrator and sample data:**
```powershell
python -m database.initialize_db
```
Expected output:
```
[OK] Database 'keylogger_security_db' created.
[OK] Tables and indexes are ready.
[OK] Administrator 'admin' created (change the password after first login).
[OK] Sample data inserted.
Database initialisation finished successfully.
```
(Use `--no-sample` to skip sample rows. The script is safe to run again.) To do the same by hand in pgAdmin 4, use Appendix B.

## 13. Running instructions

```powershell
cd C:\Projects\keylogger_security_system
.\venv\Scripts\Activate.ps1
python main.py
```
Sign in with `admin` / `Admin@12345` (or what you set in `.env`).

| Sidebar item | What you can do |
|---|---|
| Dashboard | Statistics cards, charts, latest events, application and simulation status (auto-refreshes) |
| Keylogger Simulator | Tick consent → Start → type in the box → watch the monitoring panel → Stop & Save |
| Keylogger Detection | Run a scan, select a row to read why it was flagged; report saved automatically |
| Process Monitor | Searchable, sortable list of processes with a risk column and details |
| Activity Logs | Simulation / Detection / Event history; search, date filter, delete (admin), export CSV |
| Security Reports | Preview summary, export CSV or TXT reports, open the reports folder |
| Cybersecurity Education | Ten lessons |
| Settings | Change password, test database, create administrators, safety statement |
| Logout | Ends the session (a running simulation is stopped and saved first) |

## 14. Testing procedures

### 14.1 Automated tests
```powershell
python -m pytest
```
The tests create a **separate temporary database** (`keylogger_security_test_db`) and delete it afterwards, so your real data is never touched. If PostgreSQL is not reachable, database tests are *skipped* with a message instead of failing.

| Test file | What it proves |
|---|---|
| `tests/test_auth.py` | Hashing (salted bcrypt, never plaintext), verify, login success/failure, same error for wrong user and wrong password, SQL-injection attempt, lockout, session expiry, logout, restricted admin functions, password change |
| `tests/test_database.py` | Connection and graceful failure, all 5 tables and indexes, insert/retrieve/update/delete, CHECK/UNIQUE/FK/CASCADE constraints, parameterized queries, schema idempotent, sample data |
| `tests/test_simulator.py` | Start/stop, keystroke counting (modifiers ignored), text reconstruction, saving, sensitive text refused, clear, **static checks that the simulator imports no keyboard-hook, network, subprocess or threading modules and binds keys only to its own text box** |
| `tests/test_detector.py` | Classification rules, name-only ≤ Low, High needs several indicators, explanations present, disclaimer, own process excluded, real `psutil` listing, saving to PostgreSQL, processes-inspected accumulation |
| `tests/test_activity_reports.py` | Event logging, search (wildcards literal, no SQL injection), date filters, authorised deletion + cascade, dashboard numbers, CSV export, CSV formula-injection protection, summary report |

### 14.2 Manual test plan (do this before your presentation)

| # | Action | Expected result |
|---|---|---|
| 1 | Start the app | Login screen; "● Database connected" in green |
| 2 | Log in with a wrong password | "Invalid username or password." (same message for a wrong username) |
| 3 | Fail 5 times | "Too many failed attempts. Try again in N seconds." even with the right password |
| 4 | Log in correctly | Dashboard opens; Application status = ONLINE |
| 5 | Click every sidebar item | Each page opens |
| 6 | Simulator: click **Start** without ticking consent | Warning "Consent required"; nothing starts |
| 7 | Tick consent → **Start** | Status RUNNING, start time shown, text box becomes active |
| 8 | Type `hello cybersecurity class` in the box | Monitoring panel lists each key with a time; counter = 25; stream shows the text |
| 9 | Press Shift or Ctrl alone | Counter does not change |
| 10 | Copy text somewhere and try to paste into the box | Paste is blocked |
| 11 | Click on the dashboard sidebar and type; or type in Notepad | Counter does **not** change (no capture outside the box) |
| 12 | Click **Stop & Save** | Message "Session N finished… saved"; stop time shown; box disabled |
| 13 | Start a new run, type `password: abc`, Stop | Warning: text **not stored** (session still saved) |
| 14 | pgAdmin: `SELECT * FROM simulation_sessions;` and `SELECT * FROM simulation_logs;` | Rows match what you did |
| 15 | Detection → **Run Detection Scan** | Cards show processes inspected; report-saved message; heuristic disclaimer visible |
| 16 | Make a safe demo finding: in a **second** PowerShell run `python -c "import time; time.sleep(300)  # pynput demo"`, then scan again | A `python.exe` row, **Medium**, reason "Command line references a keyboard-hooking library or API"; select it to read the explanation. Close the second window afterwards |
| 17 | Process Monitor: search `python`, select a row | Details panel shows path and command line |
| 18 | Activity Logs: search, set From/To dates, **Export CSV** | Filtered rows; CSV saved in `reports\` and opens in Excel |
| 19 | Delete a simulation record (admin) | It disappears; a `RECORD_DELETED` event appears in Security Events |
| 20 | Security Reports: generate summary TXT | File appears in the list; **Open selected** opens it |
| 21 | Settings: change password, Test connection | Success messages; log in again with the new password |
| 22 | Stop PostgreSQL service and try an action | Friendly error, no crash (restart the service afterwards) |
| 23 | **Logout** during a running simulation | Simulation is stopped and saved, login screen returns |

## 15. Expected results

* Every simulation produces one `simulation_sessions` row (with start/stop time and keystroke count) and, when the text is harmless, one `simulation_logs` row.
* Every detection scan writes one `PROCESS_SCAN` event and one `detection_logs` row per flagged process. On a normal computer most scans have **zero or few** findings (Low/Medium). That is a correct result, not a failure.
* Dashboard numbers equal the database contents (verify with the SQL in Appendix B).
* `python -m pytest` → **96 passed**.

## 16. Project limitations

* **Detection is heuristic.** It cannot guarantee to find every keylogger. Kernel-mode, firmware, hardware and well-disguised keyloggers are outside what process inspection can see. Legitimate software (macro, accessibility, remote-support tools) can trigger indicators (false positives).
* Process information may be unreadable without administrator rights; such processes are skipped.
* The simulator demonstrates *capture* only inside the application; it deliberately does not demonstrate hiding, persistence or exfiltration.
* One role (administrator). The login lockout is global and held in memory (resets when the app restarts).
* A new database connection is opened per query (simple and robust, fine for a desktop app, not tuned for many users).
* Tested on Linux with a virtual display and PostgreSQL 16; designed for and documented for Windows 11. Run the manual test plan once on your own Windows machine.

## 17. Future improvements

* Add a read-only *viewer* role (the `role` idea from the brief) and per-user lockout.
* Connection pooling (`psycopg2.pool`) and a migration tool (Alembic).
* More indicators: startup-entry inspection, loaded-driver listing, per-process network connection correlation, digital-signature verification.
* Allow/deny list for known software to reduce false positives.
* Export PDF reports, charts over longer periods, dark/light theme switch.
* Package as a single Windows `.exe` with PyInstaller.
* Optional Argon2 hashing; encrypted `.env` or Windows Credential Manager for the DB password.

---

## Appendix A – Troubleshooting (errors and solutions)

| Error / symptom | Cause | Solution |
|---|---|---|
| `ModuleNotFoundError: No module named 'customtkinter'` (or `psycopg2`, `bcrypt`, `psutil`, `dotenv`) | Virtual environment not active or packages not installed | `.\venv\Scripts\Activate.ps1` then `pip install -r requirements.txt` |
| `ModuleNotFoundError: No module named 'config'` / `'database'` | Running from the wrong folder | `cd` to the project root; run `python -m database.initialize_db` and `python main.py` from there |
| `ModuleNotFoundError: No module named '_tkinter'` / `tkinter` | Python installed without Tcl/Tk | Re-run the Python installer → Modify → tick **tcl/tk and IDLE** |
| `running scripts is disabled on this system` | PowerShell execution policy | `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` |
| `error: pg_config executable not found` while installing | Tried to build `psycopg2` from source | Use `psycopg2-binary` (already in `requirements.txt`); `pip install --upgrade pip` first |
| `password authentication failed for user "postgres"` | Wrong `DB_PASSWORD` in `.env` | Fix `.env`; test in pgAdmin with the same password |
| `Cannot connect to PostgreSQL … Connection refused` / timeout | Service stopped or wrong port/host | `Get-Service postgresql*`; `Start-Service <name>`; check `DB_PORT` (default 5432) |
| `database "keylogger_security_db" does not exist` | Not initialised | `python -m database.initialize_db` |
| `UnicodeDecodeError` when connecting (some localised Windows) | Server error text cannot be decoded, almost always wrong password/host/port | Check `.env`; the app shows it as "Cannot connect to PostgreSQL" |
| Login says "Invalid username or password" for the default admin | Admin was created with another password, or DB not initialised | Re-check `.env`; to recreate: in pgAdmin `DELETE FROM administrators WHERE username='admin';` then `python -m database.initialize_db` |
| "Too many failed attempts" | Lockout (5 failures) | Wait 30 seconds or restart the app |
| Detection shows few processes | Windows hides protected processes from non-admin users | Normal. Optionally run VS Code/PowerShell as Administrator to inspect more |
| Some icons look like boxes | Font lacks the symbol | Install/enable *Segoe UI Symbol* (included in Windows 11) |
| `pytest` skips all database tests | PostgreSQL not reachable from the test run | Start PostgreSQL and check `.env`; the skip message shows the reason |
| `permission denied to create database` | `DB_USER` is not a superuser | Use `postgres` or create the database in pgAdmin (Appendix B, step 1) |

## Appendix B – SQL for pgAdmin 4

**Step 1 – create the database.** pgAdmin → right-click *Databases* → *Create → Database…* → name `keylogger_security_db`, or open the Query Tool on the `postgres` database and run:
```sql
CREATE DATABASE keylogger_security_db;
```

**Step 2 – create tables.** Select `keylogger_security_db` → *Tools → Query Tool* → open `database/schema.sql` (folder icon) → press **F5**. (This is the full DDL: 5 tables, constraints, 9 indexes.)

**Step 3 – default administrator.** A password hash cannot be typed by hand, so create it with the script (reads `.env`): `python -m database.initialize_db --no-sample`.

**Step 4 – optional sample rows** (no administrator needed):
```sql
INSERT INTO simulation_sessions (admin_id, start_time, end_time, total_keystrokes)
VALUES (NULL, NOW() - INTERVAL '10 minutes', NOW() - INTERVAL '7 minutes', 43)
RETURNING session_id;
-- use the returned session_id below (e.g. 1)
INSERT INTO simulation_logs (session_id, demonstration_input)
VALUES (1, 'The quick brown fox jumps over the lazy dog.');
INSERT INTO detection_logs (process_name, process_id, detection_reason, risk_level)
VALUES ('sample_editor.exe', 4120, 'Sample: runs from a temp folder (illustrative only).', 'Medium');
INSERT INTO security_events (event_type, description)
VALUES ('SAMPLE_DATA', 'Sample rows inserted manually.');
```

**Useful queries for your demonstration:**
```sql
SELECT * FROM administrators;                       -- password_hash column shows bcrypt hashes, no plaintext
SELECT * FROM simulation_sessions ORDER BY start_time DESC;
SELECT * FROM simulation_logs ORDER BY log_id DESC;
SELECT process_name, process_id, risk_level, detection_reason FROM detection_logs ORDER BY detection_time DESC;
SELECT * FROM security_events ORDER BY event_timestamp DESC LIMIT 20;
SELECT COUNT(*) AS sessions, COALESCE(SUM(total_keystrokes),0) AS keystrokes FROM simulation_sessions;
```

## Appendix C – Project structure

```
keylogger_security_system/
├── main.py                  entry point
├── requirements.txt
├── .env  /  .env.example    DB credentials (the .env is NOT committed)
├── .gitignore   pytest.ini
├── README.md    DEFENSE_GUIDE.md
├── config/        settings.py
├── database/      connection.py  initialize_db.py  schema.sql
├── authentication/auth.py
├── modules/       simulator.py  detector.py  process_monitor.py  activity_logs.py  report_generator.py
├── gui/           login.py dashboard.py simulator_view.py detection_view.py process_view.py
│                  logs_view.py reports_view.py education_view.py settings_view.py  widgets.py
├── utils/         validators.py  helpers.py
├── reports/       (exported CSV / TXT files appear here)
└── tests/         conftest.py test_auth.py test_simulator.py test_detector.py
                   test_database.py test_activity_reports.py
```
Additions to the suggested structure: `gui/widgets.py`, `pytest.ini`, `tests/conftest.py`, `tests/test_activity_reports.py`, `README.md`, `DEFENSE_GUIDE.md`.
