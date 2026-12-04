"""Tests: administrator authentication, password hashing, sessions, access control."""
from datetime import datetime, timedelta

import pytest

from authentication import auth
from config import settings
from database import connection as db
from utils import validators

PASSWORD = "Test@12345"


# ----------------------------------------------------------- hashing (no DB needed)
def test_hash_is_not_plaintext_and_is_bcrypt():
    hashed = auth.hash_password(PASSWORD)
    assert hashed != PASSWORD
    assert PASSWORD not in hashed
    assert hashed.startswith("$2")            # bcrypt marker


def test_same_password_gives_different_hashes_because_of_salt():
    assert auth.hash_password(PASSWORD) != auth.hash_password(PASSWORD)


def test_verify_password_correct_and_wrong():
    hashed = auth.hash_password(PASSWORD)
    assert auth.verify_password(PASSWORD, hashed) is True
    assert auth.verify_password("Wrong@12345", hashed) is False
    assert auth.verify_password(PASSWORD, "not-a-valid-hash") is False


def test_hash_rejects_empty_and_too_long_passwords():
    with pytest.raises(ValueError):
        auth.hash_password("")
    with pytest.raises(ValueError):
        auth.hash_password("x" * 73)


@pytest.mark.parametrize("password, ok", [
    ("Short1A", False), ("alllowercase1", False), ("ALLUPPERCASE1", False),
    ("NoDigitsHere", False), ("Valid@12345", True), ("", False)])
def test_password_policy(password, ok):
    assert validators.validate_password_strength(password)[0] is ok


@pytest.mark.parametrize("username, ok", [
    ("admin", True), ("a_b.c-1", True), ("ab", False), ("has space", False),
    ("x' OR '1'='1", False), ("", False)])
def test_username_validation(username, ok):
    assert validators.validate_username(username)[0] is ok


# ------------------------------------------------------------- login (needs PostgreSQL)
def test_login_success_starts_session(admin_user):
    admin_id = auth.login("tester", PASSWORD)
    assert admin_id == admin_user["admin_id"]
    assert auth.session.is_authenticated
    assert auth.session.username == "tester"


def test_password_is_stored_hashed_in_database(admin_user):
    row = db.fetch_one("SELECT password_hash FROM administrators WHERE username = 'tester'")
    assert row["password_hash"] != PASSWORD
    assert row["password_hash"].startswith("$2")


def test_wrong_password_and_unknown_user_give_the_same_message(admin_user):
    with pytest.raises(auth.AuthError) as wrong_pw:
        auth.login("tester", "Wrong@12345")
    with pytest.raises(auth.AuthError) as no_user:
        auth.login("nobody", PASSWORD)
    assert str(wrong_pw.value) == str(no_user.value) == "Invalid username or password."
    assert not auth.session.is_authenticated


def test_empty_fields_are_rejected(admin_user):
    with pytest.raises(auth.AuthError):
        auth.login("", "")


def test_sql_injection_in_username_does_not_bypass_login(admin_user):
    with pytest.raises(auth.AuthError):
        auth.login("tester' OR '1'='1' --", "anything")
    assert not auth.session.is_authenticated


def test_failed_and_successful_logins_are_logged(admin_user):
    with pytest.raises(auth.AuthError):
        auth.login("tester", "Wrong@12345")
    auth.login("tester", PASSWORD)
    types = [r["event_type"] for r in db.fetch_all("SELECT event_type FROM security_events")]
    assert "LOGIN_FAILED" in types and "LOGIN" in types


def test_lockout_after_repeated_failures(admin_user):
    for _ in range(settings.MAX_FAILED_LOGINS):
        with pytest.raises(auth.AuthError):
            auth.login("tester", "Wrong@12345")
    with pytest.raises(auth.AuthError, match="Too many failed attempts"):
        auth.login("tester", PASSWORD)          # even the right password is refused while locked


def test_logout_clears_session_and_logs_event(logged_in):
    auth.logout()
    assert not auth.session.is_authenticated
    assert db.fetch_one("SELECT 1 FROM security_events WHERE event_type = 'LOGOUT'")


def test_session_expires_after_inactivity(logged_in):
    auth.session._last_activity = datetime.now() - timedelta(minutes=settings.SESSION_TIMEOUT_MINUTES + 1)
    assert auth.session.is_authenticated is False


# ----------------------------------------------------- restricted administrative functions
def test_admin_functions_require_login(admin_user):
    with pytest.raises(auth.AuthError):
        auth.session.require_admin()
    with pytest.raises(auth.AuthError):
        auth.create_administrator("newadmin", "Valid@12345")
    with pytest.raises(auth.AuthError):
        auth.change_password(PASSWORD, "Newpass@123")


def test_create_administrator_hashes_password_and_rejects_duplicates(logged_in):
    new_id = auth.create_administrator("second_admin", "Valid@12345")
    row = db.fetch_one("SELECT password_hash FROM administrators WHERE admin_id = %s", (new_id,))
    assert row["password_hash"].startswith("$2")
    with pytest.raises(auth.AuthError, match="already exists"):
        auth.create_administrator("second_admin", "Valid@12345")
    with pytest.raises(auth.AuthError):
        auth.create_administrator("weak_user", "weak")


def test_change_password(logged_in):
    with pytest.raises(auth.AuthError, match="incorrect"):
        auth.change_password("Wrong@12345", "Newpass@123")
    auth.change_password(PASSWORD, "Newpass@123")
    auth.logout()
    with pytest.raises(auth.AuthError):
        auth.login("tester", PASSWORD)           # old password no longer works
    assert auth.login("tester", "Newpass@123")
