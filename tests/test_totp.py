import sqlite3
import threading
from urllib.parse import parse_qs, unquote, urlparse

import pyotp
import pytest
from cryptography.fernet import Fernet

import db as database
import totp_service as service

NOW = 1_800_000_015  # fixed time, in the middle of a step


@pytest.fixture(autouse=True)
def setup(tmp_path, monkeypatch):
    path = str(tmp_path / "test.db")
    monkeypatch.setenv("DATABASE_PATH", path)
    monkeypatch.setenv("TOTP_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setattr(service.time, "time", lambda: NOW)
    database.init_db()
    with database.connect() as conn:
        conn.executemany("INSERT INTO users (id, username, password_hash) VALUES (?, ?, 'x')",
                         [(1, "adeena"), (2, "test")])
    return path


def new_secret(user_id=1):
    return pyotp.parse_uri(service.create_secret(user_id)).secret


def code_at(secret, offset=0):
    return pyotp.TOTP(secret).at(NOW + offset * 30)


def stored(path, user_id=1):
    db = sqlite3.connect(path)
    row = db.execute("SELECT totp_secret, totp_enabled, last_totp_step FROM users WHERE id=?", (user_id,)).fetchone()
    db.close()
    return row


def test_secret_same_until_enabled_then_refused():
    secret = new_secret(1)
    assert new_secret() == secret
    assert not service.is_totp_enabled(1)
    assert service.verify_totp(1, code_at(secret))
    assert service.is_totp_enabled(1)
    with pytest.raises(Exception):
        service.create_secret(1)


def test_users_differ_and_secret_is_encrypted(setup):
    a, b = new_secret(1), new_secret(2)
    assert a != b
    assert a not in stored(setup)[0]


def test_uri():
    uri = urlparse(service.create_secret(1))
    query = parse_qs(uri.query)
    assert (uri.scheme, uri.netloc) == ("otpauth", "totp")
    assert unquote(uri.path) == "/TwoFactorDemo:adeena"
    assert query["issuer"] == ["TwoFactorDemo"]
    assert len(query["secret"][0]) == 32


def test_wrong_code_does_not_enable():
    secret = new_secret(1)
    valid = {code_at(secret, o) for o in (-1, 0, 1)}
    wrong = next(f"{n:06d}" for n in range(10) if f"{n:06d}" not in valid)
    assert not service.verify_totp(1, wrong)
    assert not service.is_totp_enabled(1)


@pytest.mark.parametrize("bad", [None, 123456, "", "12345", "1234567", "abcdef", "１２３４５６"])
def test_bad_input(bad):
    service.create_secret(1)
    assert not service.verify_totp(1, bad)


@pytest.mark.parametrize("offset,expected", [(-2, False), (-1, True), (0, True), (1, True), (2, False)])
def test_time_window(offset, expected):
    secret = new_secret(1)
    assert service.verify_totp(1, code_at(secret, offset)) is expected


@pytest.mark.parametrize("offset", [-1, 0, 1])
def test_reuse_rejected(offset, monkeypatch):
    secret = new_secret(1)
    code = code_at(secret, offset)
    assert service.verify_totp(1, code)
    assert not service.verify_totp(1, code)
    # still rejected when it comes back through the clock drift window
    monkeypatch.setattr(service.time, "time", lambda: NOW + (offset + 1) * 30)
    assert not service.verify_totp(1, code)


def test_newer_step_accepted_older_blocked():
    secret = new_secret(1)
    assert service.verify_totp(1, code_at(secret, 0))
    assert service.verify_totp(1, code_at(secret, 1))
    assert not service.verify_totp(1, code_at(secret, -1))


def test_simultaneous_requests():
    secret = new_secret(1)
    code = code_at(secret)
    barrier = threading.Barrier(10)
    results = []

    def attempt():
        barrier.wait()
        results.append(service.verify_totp(1, code))

    threads = [threading.Thread(target=attempt) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(results) == 10 and results.count(True) == 1


@pytest.mark.parametrize("key", [None, "not-a-key", Fernet.generate_key().decode()])
def test_missing_invalid_or_wrong_key(key, monkeypatch):
    secret = new_secret(1)
    if key is None:
        monkeypatch.delenv("TOTP_ENCRYPTION_KEY")
    else:
        monkeypatch.setenv("TOTP_ENCRYPTION_KEY", key)
    assert not service.verify_totp(1, code_at(secret))
    with pytest.raises(Exception):
        service.create_secret(1)


def test_missing_user():
    assert not service.verify_totp(99, "123456")
    assert not service.is_totp_enabled(99)
    with pytest.raises(ValueError):
        service.create_secret(99)


def test_database_failure(monkeypatch):
    secret = new_secret(1)
    monkeypatch.setenv("DATABASE_PATH", "/no/such/dir/file.db")
    assert not service.verify_totp(1, code_at(secret))
    with pytest.raises(Exception):
        service.is_totp_enabled(1)


def test_failed_save_is_not_accepted(setup):
    # reading works but the write fails
    secret = new_secret(1)
    db = sqlite3.connect(setup)
    db.execute("CREATE TRIGGER block BEFORE UPDATE ON users BEGIN SELECT RAISE(ABORT, 'x'); END")
    db.commit()
    db.close()
    assert not service.verify_totp(1, code_at(secret))


# last six digits of the 8-digit SHA-1 values in RFC 6238 Appendix B
@pytest.mark.parametrize("t,expected", [(59, "287082"), (1111111109, "081804"), (1111111111, "050471"),
                                        (1234567890, "005924"), (2000000000, "279037"), (20000000000, "353130")])
def test_rfc_vectors(t, expected):
    assert pyotp.TOTP("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").at(t) == expected
