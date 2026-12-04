"""Input validation helpers (used by login, settings, simulator, and logs)."""
import re

from config import settings

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,50}$")

# Words that suggest the user is typing a real secret into the demo box.
SENSITIVE_PATTERNS = [
    re.compile(r"\bpass(word|wd|code)?\s*[:=]", re.I),
    re.compile(r"\b(pin|cvv|otp|secret|token|api[_-]?key)\s*[:=]", re.I),
    re.compile(r"\b(?:\d[ -]?){13,19}\b"),              # card-like number
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),  # e-mail address
]


def validate_username(username):
    """Return (ok, message)."""
    if not username or not username.strip():
        return False, "Username is required."
    if not USERNAME_RE.match(username.strip()):
        return False, "Username must be 3-50 characters: letters, digits, . _ -"
    return True, ""


def validate_password_strength(password):
    """Return (ok, message). Enforces a basic but sensible password policy."""
    if not password:
        return False, "Password is required."
    if len(password) < settings.MIN_PASSWORD_LENGTH:
        return False, f"Password must be at least {settings.MIN_PASSWORD_LENGTH} characters."
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain an uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must contain a lowercase letter."
    if not re.search(r"\d", password):
        return False, "Password must contain a digit."
    return True, ""


def contains_sensitive_data(text):
    """True if the text looks like a credential, card number or e-mail address.

    The simulator refuses to *store* such text. This keeps the demonstration
    educational and prevents it from ever holding real personal data.
    """
    return any(p.search(text or "") for p in SENSITIVE_PATTERNS)


def validate_demo_text(text):
    """Return (ok, message) for text that is about to be saved to the database."""
    if not text or not text.strip():
        return False, "There is no demonstration input to save."
    if len(text) > settings.MAX_DEMO_INPUT_LENGTH:
        return False, f"Demonstration input is limited to {settings.MAX_DEMO_INPUT_LENGTH} characters."
    if contains_sensitive_data(text):
        return False, ("The text looks like a password, card number or e-mail address. "
                       "Only harmless demonstration text may be saved.")
    return True, ""


def validate_date(value):
    """Accept an empty string or YYYY-MM-DD. Return (ok, message)."""
    if not value:
        return True, ""
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value.strip()):
        return False, "Date must use the format YYYY-MM-DD."
    from datetime import datetime
    try:
        datetime.strptime(value.strip(), "%Y-%m-%d")
    except ValueError:
        return False, "That is not a valid calendar date."
    return True, ""
