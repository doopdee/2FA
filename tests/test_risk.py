"""New-device checks and the login log. Owner: Zoya. Written by Waleed."""

import time

import pytest

import accounts
import db
import risk
import totp_service
from app import DEVICE_COOKIE_SECONDS, create_app

PASSWORD = "correct horse battery"


@pytest.fixture(autouse=True)
def database(tmp_path, monkeypatch):
    path = tmp_path / "test.db"
    monkeypatch.setenv("DATABASE_PATH", str(path))
    db.init_db()
    return path


@pytest.fixture
def user_id():
    return accounts.create_user("zoya", PASSWORD)


def rows(sql):
    with db.connect() as conn:
        return [tuple(row) for row in conn.execute(sql)]


def set_last_seen(seconds_ago):
    with db.connect() as conn:
        conn.execute("UPDATE devices SET last_seen = ?", (int(time.time()) - seconds_ago,))


def test_remembered_device_is_known(user_id):
    token = risk.remember_device(user_id)
    assert risk.is_known_device(user_id, token)
    assert not risk.is_known_device(user_id, "made-up-token")


def test_token_does_not_work_for_another_user(user_id):
    other = accounts.create_user("adeena", PASSWORD)
    assert not risk.is_known_device(other, risk.remember_device(user_id))


def test_only_the_hash_is_stored(user_id, database):
    token = risk.remember_device(user_id)
    stored = rows("SELECT token_hash FROM devices")[0][0]
    assert token.encode() not in database.read_bytes()
    # A hash stolen from the database must not work as a cookie.
    assert not risk.is_known_device(user_id, stored)


def device_age():
    return time.time() - rows("SELECT last_seen FROM devices")[0][0]


def test_only_renewing_updates_last_seen(user_id):
    token = risk.remember_device(user_id)
    set_last_seen(3600)
    assert risk.is_known_device(user_id, token)
    assert device_age() >= 3600
    risk.renew_device(user_id, token)
    assert device_age() < 60


def test_renewing_changes_only_that_device(user_id):
    first, second = risk.remember_device(user_id), risk.remember_device(user_id)
    set_last_seen(DEVICE_COOKIE_SECONDS - 60)
    risk.renew_device(user_id, first)
    ages = [time.time() - seen for (seen,) in rows("SELECT last_seen FROM devices ORDER BY id")]
    assert ages[0] < 60 < ages[1]
    assert risk.is_known_device(user_id, second)


def test_expired_devices_are_deleted(user_id):
    other = accounts.create_user("adeena", PASSWORD)
    risk.remember_device(user_id)
    risk.remember_device(other)
    set_last_seen(DEVICE_COOKIE_SECONDS + 60)
    current = risk.remember_device(user_id)
    risk.remember_device(user_id)  # must keep the device that has not expired
    assert risk.is_known_device(user_id, current)
    # Only this user's expired device is gone.
    assert rows("SELECT user_id FROM devices ORDER BY id") == [(other,), (user_id,), (user_id,)]


def test_device_is_forgotten_after_90_days(user_id):
    assert risk.DEVICE_SECONDS == DEVICE_COOKIE_SECONDS
    token = risk.remember_device(user_id)
    set_last_seen(DEVICE_COOKIE_SECONDS - 60)
    assert risk.is_known_device(user_id, token)
    set_last_seen(DEVICE_COOKIE_SECONDS + 60)
    assert not risk.is_known_device(user_id, token)
    # The failed check must not bring the old token back to life.
    assert not risk.is_known_device(user_id, token)


def test_events_have_user_ip_and_time(user_id):
    risk.log_event(user_id, "login", "10.0.0.1")
    risk.log_event(None, "password_failed", "10.0.0.2")
    events = rows("SELECT user_id, event, ip, created_at FROM login_events ORDER BY id")
    assert [event[:3] for event in events] == [
        (user_id, "login", "10.0.0.1"),
        (None, "password_failed", "10.0.0.2"),
    ]
    assert all(abs(event[3] - time.time()) < 5 for event in events)


def test_only_a_completed_login_renews_the_device(user_id, monkeypatch):
    monkeypatch.setattr(totp_service, "is_totp_enabled", lambda user_id: True)
    monkeypatch.setattr(totp_service, "verify_totp", lambda user_id, code: code == "918273")
    client = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False}).test_client()

    def send_password(password):
        return client.post("/login", data={"username": "zoya", "password": password})

    def send_code(code):
        return client.post("/login/code", data={"code": code})

    send_password(PASSWORD)
    assert send_code("918273").location == "/dashboard"
    client.post("/logout")

    set_last_seen(3600)
    assert send_password("wrong-guess").status_code == 401
    assert send_password(PASSWORD).location == "/login/code"
    assert send_code("000000").status_code == 401
    assert device_age() >= 3600
    assert send_code("918273").location == "/dashboard"
    assert device_age() < 60


def test_second_browser_gives_an_alert_and_a_log_entry(user_id, database, monkeypatch):
    monkeypatch.setattr(totp_service, "is_totp_enabled", lambda user_id: True)
    monkeypatch.setattr(totp_service, "verify_totp", lambda user_id, code: code == "918273")
    app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False})

    def log_in(client):
        client.post("/login", data={"username": "zoya", "password": "wrong-guess"})
        client.post("/login", data={"username": "zoya", "password": PASSWORD})
        client.post("/login/code", data={"code": "918273"})
        return client.get("/dashboard").text

    first, second = app.test_client(), app.test_client()
    log_in(first)
    first.post("/logout")
    assert "Security alert" not in log_in(first)
    assert "Security alert" in log_in(second)

    names = [name for (name,) in rows("SELECT event FROM login_events")]
    assert names.count("new_device") == 2  # each browser once
    assert names.count("password_failed") == 3
    for secret in (PASSWORD, "wrong-guess", "918273"):
        assert secret.encode() not in database.read_bytes()
