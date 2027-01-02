"""The shared Postgres database used on Vercel. Skipped without TEST_DATABASE_URL."""

import os
import re
import secrets
from concurrent.futures import ThreadPoolExecutor

import pyotp
import pytest

import accounts
import db
import protection
import risk
from app import create_app

SERVER = os.environ.get("TEST_DATABASE_URL")
PASSWORD = "correct horse battery"
needs_server = pytest.mark.skipif(not SERVER, reason="TEST_DATABASE_URL is not set")


@pytest.fixture
def postgres(monkeypatch):
    """Tables in a schema of their own, removed after the test."""
    import psycopg
    from psycopg.conninfo import make_conninfo

    schema = f"test_{secrets.token_hex(6)}"
    with psycopg.connect(SERVER) as conn:
        conn.execute(f"CREATE SCHEMA {schema}")
    monkeypatch.setenv("DATABASE_URL", make_conninfo(SERVER, options=f"-c search_path={schema}"))
    yield
    with psycopg.connect(SERVER) as conn:
        conn.execute(f"DROP SCHEMA {schema} CASCADE")


def new_copy():
    return create_app({"TESTING": True, "WTF_CSRF_ENABLED": False}).test_client()


def move(old, new):
    """Send the same browser's cookies to another copy of the site."""
    for cookie in old._cookies.values():
        new.set_cookie(cookie.key, cookie.value)
    return new


@needs_server
def test_sign_up_can_move_between_copies_of_the_site(postgres):
    first = new_copy()
    form = {"username": "zainab", "password": PASSWORD, "confirm": PASSWORD}
    assert first.post("/register", data=form).location == "/setup"
    key = re.search(r'mono key">([^<]+)', first.get("/setup").text).group(1).replace(" ", "")

    second = move(first, new_copy())
    page = second.post("/setup", data={"code": pyotp.TOTP(key).now()})
    assert page.status_code == 200
    backup_code = re.search(r"\b[0-9a-f]{5}-[0-9a-f]{5}\b", page.text).group()
    assert second.get("/dashboard").status_code == 200

    third = new_copy()
    login = {"username": "zainab", "password": PASSWORD}
    assert third.post("/login", data=login).location == "/login/code"
    assert third.post("/login/backup-code", data={"code": backup_code}).location == "/dashboard"
    third.post("/logout")
    third.post("/login", data=login)
    assert third.post("/login/backup-code", data={"code": backup_code}).status_code == 401


@needs_server
def test_copies_can_start_together(postgres):
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda _: db.init_db(), range(8)))


@needs_server
def test_rules_and_devices(postgres):
    db.init_db()
    user_id = accounts.create_user("zoya", PASSWORD)
    assert accounts.create_user("zoya", PASSWORD) is None
    token = risk.remember_device(user_id)
    assert risk.is_known_device(user_id, token)
    risk.renew_device(user_id, token)
    risk.log_event(None, "password_failed", "127.0.0.1")
    with pytest.raises(db.IntegrityError):
        with db.connect() as conn:
            conn.execute("INSERT INTO attempts (user_id, kind, success) VALUES (999, 'totp', 0)")


@needs_server
def test_failures_that_arrive_together_still_lock(postgres):
    db.init_db()
    for number in range(5):
        user_id = accounts.create_user(f"user{number}", PASSWORD)
        with ThreadPoolExecutor(5) as pool:
            list(pool.map(lambda _: protection.record_attempt(user_id, "totp", False), range(5)))
        assert protection.is_locked(user_id)


def test_vercel_refuses_to_start_without_a_shared_database(monkeypatch):
    monkeypatch.setenv("VERCEL", "1")
    with pytest.raises(RuntimeError, match="DATABASE_URL"):
        db.init_db()
