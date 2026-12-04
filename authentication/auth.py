"""Administrator authentication and session management.

* Passwords are hashed with bcrypt (salted, slow by design). The plaintext
  password is never stored or logged.
* All SQL uses parameters.
* A small in-memory ``Session`` object tracks who is logged in and expires
  after a period of inactivity.
* Repeated failed logins temporarily lock the login form (basic brute-force
  protection).
"""
import time
from datetime import datetime, timedelta

import bcrypt

from config import settings
from database import connection as db
from utils.validators import validate_password_strength, validate_username


class AuthError(Exception):
    """Raised for a failed login or an unauthorised action."""


# --------------------------------------------------------------------------
# Password hashing
# --------------------------------------------------------------------------
def hash_password(plain):
    """Return a bcrypt hash (as str) for the given plaintext password."""
    if not plain:
        raise ValueError("Password must not be empty.")
    # bcrypt only uses the first 72 bytes, so we reject longer input explicitly
    if len(plain.encode("utf-8")) > 72:
        raise ValueError("Password must be 72 bytes or fewer.")
    return bcrypt.hashpw(plain.encode("utf-8"), bcrypt.gensalt(rounds=settings.BCRYPT_ROUNDS)).decode("utf-8")


def verify_password(plain, hashed):
    """True when ``plain`` matches the stored bcrypt hash."""
    try:
        return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))
    except (ValueError, AttributeError):
        return False


# --------------------------------------------------------------------------
# Session
# --------------------------------------------------------------------------
class Session:
    """Holds the currently logged-in administrator."""

    def __init__(self):
        self.admin_id = None
        self.username = None
        self.role = None
        self.login_time = None
        self._last_activity = None

    @property
    def is_authenticated(self):
        if self.admin_id is None:
            return False
        idle = datetime.now() - self._last_activity
        if idle > timedelta(minutes=settings.SESSION_TIMEOUT_MINUTES):
            self.clear()
            return False
        return True

    def start(self, admin_id, username):
        self.admin_id = admin_id
        self.username = username
        self.role = "administrator"
        self.login_time = datetime.now()
        self._last_activity = self.login_time

    def touch(self):
        """Call on user activity to keep the session alive."""
        if self.admin_id is not None:
            self._last_activity = datetime.now()

    def clear(self):
        self.admin_id = self.username = self.role = None
        self.login_time = self._last_activity = None

    def require_admin(self):
        """Guard for administrative functions."""
        if not self.is_authenticated or self.role != "administrator":
            raise AuthError("Administrator login required.")


session = Session()

# --------------------------------------------------------------------------
# Login throttling
# --------------------------------------------------------------------------
_failed_attempts = 0
_locked_until = 0.0


def lockout_remaining():
    return max(0, int(_locked_until - time.time()))


def _register_failure():
    global _failed_attempts, _locked_until
    _failed_attempts += 1
    if _failed_attempts >= settings.MAX_FAILED_LOGINS:
        _locked_until = time.time() + settings.LOCKOUT_SECONDS
        _failed_attempts = 0


def reset_throttle():
    global _failed_attempts, _locked_until
    _failed_attempts, _locked_until = 0, 0.0


# --------------------------------------------------------------------------
# Account operations
# --------------------------------------------------------------------------
def create_administrator(username, password):
    """Create an administrator (administrators only). Returns the new admin_id."""
    session.require_admin()
    ok, msg = validate_username(username)
    if not ok:
        raise AuthError(msg)
    ok, msg = validate_password_strength(password)
    if not ok:
        raise AuthError(msg)
    if db.fetch_one("SELECT 1 FROM administrators WHERE username = %s", (username.strip(),)):
        raise AuthError("That username already exists.")
    return db.insert_returning(
        "INSERT INTO administrators (username, password_hash) VALUES (%s, %s) RETURNING admin_id",
        (username.strip(), hash_password(password)),
    )


def login(username, password):
    """Authenticate and start the session. Raises AuthError with a safe message."""
    wait = lockout_remaining()
    if wait:
        raise AuthError(f"Too many failed attempts. Try again in {wait} seconds.")
    if not username or not password:
        raise AuthError("Enter both username and password.")

    row = db.fetch_one(
        "SELECT admin_id, username, password_hash FROM administrators WHERE username = %s",
        (username.strip(),),
    )
    # Same message for "no such user" and "wrong password" so attackers cannot
    # discover which usernames exist.
    if row is None or not verify_password(password, row["password_hash"]):
        _register_failure()
        db.log_event("LOGIN_FAILED", f"Failed login attempt for username '{username.strip()[:50]}'.")
        raise AuthError("Invalid username or password.")

    reset_throttle()
    session.start(row["admin_id"], row["username"])
    db.log_event("LOGIN", f"Administrator '{row['username']}' logged in.")
    return row["admin_id"]


def logout():
    """End the session and record the event."""
    if session.username:
        db.log_event("LOGOUT", f"Administrator '{session.username}' logged out.")
    session.clear()


def change_password(old_password, new_password):
    """Change the logged-in administrator's password."""
    session.require_admin()
    ok, msg = validate_password_strength(new_password)
    if not ok:
        raise AuthError(msg)
    row = db.fetch_one("SELECT password_hash FROM administrators WHERE admin_id = %s",
                       (session.admin_id,))
    if row is None or not verify_password(old_password, row["password_hash"]):
        raise AuthError("Current password is incorrect.")
    db.execute("UPDATE administrators SET password_hash = %s WHERE admin_id = %s",
               (hash_password(new_password), session.admin_id))
    db.log_event("PASSWORD_CHANGED", f"Administrator '{session.username}' changed their password.")
    session.touch()
