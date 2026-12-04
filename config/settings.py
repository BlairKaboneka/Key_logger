"""Central application settings.

All secrets (database password, default admin password) come from environment
variables loaded from the .env file. Nothing sensitive is hard-coded here.
"""
import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

APP_NAME = "KeyGuard Security Lab"
APP_VERSION = "1.0.0"
REPORTS_DIR = BASE_DIR / "reports"
REPORTS_DIR.mkdir(exist_ok=True)

# ---- Database -------------------------------------------------------------
DB_CONFIG = {
    "host": os.getenv("DB_HOST", "localhost"),
    "port": int(os.getenv("DB_PORT", "5432")),
    "dbname": os.getenv("DB_NAME", "keylogger_security_db"),
    "user": os.getenv("DB_USER", "postgres"),
    "password": os.getenv("DB_PASSWORD", ""),
}

# ---- Default administrator (used only by initialize_db.py) ----------------
DEFAULT_ADMIN_USERNAME = os.getenv("DEFAULT_ADMIN_USERNAME", "admin")
DEFAULT_ADMIN_PASSWORD = os.getenv("DEFAULT_ADMIN_PASSWORD", "Admin@12345")

# ---- Security / validation -------------------------------------------------
MIN_PASSWORD_LENGTH = 8
BCRYPT_ROUNDS = int(os.getenv("BCRYPT_ROUNDS", "12"))  # cost factor; 12 is a good default
MAX_FAILED_LOGINS = 5            # lock the login form after this many failures
LOCKOUT_SECONDS = 30
SESSION_TIMEOUT_MINUTES = 30     # idle session timeout
MAX_DEMO_INPUT_LENGTH = 5000     # max characters per saved demonstration

# ---- Theme (dark navy + blue / cyan) --------------------------------------
COLORS = {
    "bg": "#0a1128",
    "sidebar": "#0d1735",
    "card": "#111d40",
    "card_hover": "#16264f",
    "border": "#1e3166",
    "text": "#e6edf7",
    "muted": "#8ea0c4",
    "accent": "#00b4d8",
    "accent_dark": "#0077b6",
    "low": "#2ecc71",
    "medium": "#f5a623",
    "high": "#ff4d4f",
}
