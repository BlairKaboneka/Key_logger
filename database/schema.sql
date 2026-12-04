-- =========================================================================
-- Keylogger Simulation and Detection System - PostgreSQL schema
-- Database: keylogger_security_db
--
-- Run order (pgAdmin 4):
--   1. Create the database (see README / docs, or run initialize_db.py).
--   2. Connect to keylogger_security_db and run this whole file.
-- The script is idempotent: it can be run more than once safely.
-- =========================================================================

-- Table 1: administrators ---------------------------------------------------
CREATE TABLE IF NOT EXISTS administrators (
    admin_id      SERIAL PRIMARY KEY,
    username      VARCHAR(100) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT chk_username_not_blank CHECK (length(trim(username)) >= 3)
);

-- Table 2: simulation_sessions ---------------------------------------------
CREATE TABLE IF NOT EXISTS simulation_sessions (
    session_id       SERIAL PRIMARY KEY,
    admin_id         INTEGER REFERENCES administrators(admin_id) ON DELETE SET NULL,
    start_time       TIMESTAMP NOT NULL,
    end_time         TIMESTAMP,
    total_keystrokes INTEGER DEFAULT 0,
    CONSTRAINT chk_keystrokes_non_negative CHECK (total_keystrokes >= 0),
    CONSTRAINT chk_end_after_start CHECK (end_time IS NULL OR end_time >= start_time)
);

-- Table 3: simulation_logs --------------------------------------------------
CREATE TABLE IF NOT EXISTS simulation_logs (
    log_id              SERIAL PRIMARY KEY,
    session_id          INTEGER REFERENCES simulation_sessions(session_id) ON DELETE CASCADE,
    demonstration_input TEXT,
    timestamp           TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Table 4: detection_logs ---------------------------------------------------
CREATE TABLE IF NOT EXISTS detection_logs (
    detection_id     SERIAL PRIMARY KEY,
    process_name     VARCHAR(255),
    process_id       INTEGER,
    detection_reason TEXT,
    risk_level       VARCHAR(20),
    detection_time   TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT chk_risk_level CHECK (risk_level IN ('Low', 'Medium', 'High'))
);

-- Table 5: security_events --------------------------------------------------
CREATE TABLE IF NOT EXISTS security_events (
    event_id        SERIAL PRIMARY KEY,
    event_type      VARCHAR(100),
    description     TEXT,
    event_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Indexes ------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS idx_sessions_admin      ON simulation_sessions(admin_id);
CREATE INDEX IF NOT EXISTS idx_sessions_start      ON simulation_sessions(start_time DESC);
CREATE INDEX IF NOT EXISTS idx_simlogs_session     ON simulation_logs(session_id);
CREATE INDEX IF NOT EXISTS idx_simlogs_time        ON simulation_logs(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_detection_time      ON detection_logs(detection_time DESC);
CREATE INDEX IF NOT EXISTS idx_detection_risk      ON detection_logs(risk_level);
CREATE INDEX IF NOT EXISTS idx_detection_process   ON detection_logs(process_name);
CREATE INDEX IF NOT EXISTS idx_events_time         ON security_events(event_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_type         ON security_events(event_type);
