"""The database, password storage and the two step session. Owner: Waleed."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest
from argon2 import PasswordHasher

import accounts
import db
import totp_service
from app import create_app

PASSWORD = "correct horse battery"


@pytest.fixture(autouse=True)
def database(tmp_path, monkeypatch):
    """A new, empty database for every test."""
    path = tmp_path / "data" / "test.db"
    monkeypatch.setenv("DATABASE_PATH", str(path))
    db.init_db()
    return path


def stored_hash(username):
    with db.connect() as conn:
        return conn.execute(
            "SELECT password_hash FROM users WHERE username = ?", (username,)
        ).fetchone()[0]


# Database


def test_tables_match_the_team_plan():
    plan = {
        "users": "id username password_hash totp_secret totp_enabled last_totp_step locked_until",
        "backup_codes": "id user_id code_hash used_at",
        "attempts": "id user_id kind success created_at",
        "devices": "id user_id token_hash last_seen",
        "login_events": "id user_id event ip created_at",
    }
    with db.connect() as conn:
        for table, columns in plan.items():
            found = [row["name"] for row in conn.execute(f"PRAGMA table_info({table})")]
            assert found == columns.split()


def test_accounts_survive_a_restart():
    user_id = accounts.create_user("waleed", PASSWORD)
    db.init_db()
    assert accounts.check_password("waleed", PASSWORD) == user_id


def test_an_error_undoes_the_changes():
    with pytest.raises(RuntimeError):
        with db.connect() as conn:
            conn.execute("INSERT INTO users (username, password_hash) VALUES ('x', 'y')")
            raise RuntimeError
    assert accounts.get_user_id("x") is None


def test_events_allow_an_unknown_user_but_attempts_do_not():
    with db.connect() as conn:
        conn.execute("INSERT INTO login_events (user_id, event) VALUES (NULL, 'password_failed')")
    with pytest.raises(sqlite3.IntegrityError):
        with db.connect() as conn:
            conn.execute("INSERT INTO attempts (user_id, kind, success) VALUES (999, 'totp', 0)")


# Accounts


def test_register_and_check_password():
    user_id = accounts.create_user("waleed", PASSWORD)
    assert accounts.get_user_id("waleed") == user_id
    assert accounts.check_password("waleed", PASSWORD) == user_id
    assert accounts.check_password("waleed", "wrong") is None


def test_unknown_user():
    assert accounts.get_user_id("nobody") is None
    assert accounts.check_password("nobody", PASSWORD) is None


def test_taken_username_keeps_the_first_password():
    user_id = accounts.create_user("waleed", PASSWORD)
    assert accounts.create_user("waleed", "another password") is None
    assert accounts.check_password("waleed", PASSWORD) == user_id


def test_same_username_at_the_same_moment():
    with ThreadPoolExecutor(8) as pool:
        ids = list(pool.map(lambda _: accounts.create_user("waleed", PASSWORD), range(8)))
    assert len([i for i in ids if i is not None]) == 1


def test_no_readable_password_in_the_database_file(database):
    accounts.create_user("waleed", PASSWORD)
    assert PASSWORD.encode() not in database.read_bytes()
    assert stored_hash("waleed").startswith("$argon2id$")


def test_equal_passwords_have_different_hashes():
    accounts.create_user("one", PASSWORD)
    accounts.create_user("two", PASSWORD)
    assert stored_hash("one") != stored_hash("two")


def test_old_hashes_are_upgraded_at_login():
    user_id = accounts.create_user("waleed", PASSWORD)
    weak = PasswordHasher(time_cost=1, memory_cost=1024).hash(PASSWORD)
    with db.connect() as conn:
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (weak, user_id))
    assert accounts.check_password("waleed", PASSWORD) == user_id
    assert stored_hash("waleed") != weak
    assert accounts.check_password("waleed", PASSWORD) == user_id


@pytest.mark.parametrize("attack", ["' OR '1'='1", "waleed' --", "'; DROP TABLE users; --"])
def test_sql_injection_does_nothing(attack):
    user_id = accounts.create_user("waleed", PASSWORD)
    assert accounts.get_user_id(attack) is None
    assert accounts.check_password(attack, PASSWORD) is None
    assert accounts.check_password("waleed", attack) is None
    assert accounts.get_user_id("waleed") == user_id


# Sessions, with real accounts


def test_password_alone_never_opens_the_dashboard(monkeypatch):
    monkeypatch.setattr(totp_service, "is_totp_enabled", lambda user_id: True)
    monkeypatch.setattr(totp_service, "verify_totp", lambda user_id, code: code == "123456")
    user_id = accounts.create_user("waleed", PASSWORD)
    client = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False}).test_client()

    client.post("/login", data={"username": "waleed", "password": PASSWORD})
    with client.session_transaction() as session:
        assert session["pending_user_id"] == user_id
        assert "user_id" not in session
    assert client.get("/dashboard").location == "/login"

    client.post("/login/code", data={"code": "123456"})
    with client.session_transaction() as session:
        assert session["user_id"] == user_id
        assert "pending_user_id" not in session
    assert client.get("/dashboard").status_code == 200

    client.post("/logout")
    with client.session_transaction() as session:
        assert "user_id" not in session
    assert client.get("/dashboard").location == "/login"
