"""How the app uses each module, run against small fakes.

Every module function is replaced here, so these tests keep working when
teammates merge their real code.
"""

import pytest

import accounts
import app as app_module
import protection
import risk
import totp_service
from app import create_app

PASSWORD = "correct horse"


class State:
    def __init__(self):
        self.enabled = False
        self.locked = False
        self.failures = 0
        self.attempts = []  # (kind, success, limit)
        self.events = []
        self.tokens = []


@pytest.fixture
def state(monkeypatch):
    state = State()

    def verify_totp(user_id, code):
        if code != "123456":
            return False
        state.enabled = True
        return True

    def record_attempt(user_id, kind, success, limit):
        state.attempts.append((kind, success, limit))
        state.failures = 0 if success else state.failures + 1
        state.locked = state.failures >= limit

    def remember_device(user_id):
        state.tokens.append(f"token-{len(state.tokens)}")
        return state.tokens[-1]

    fakes = {
        accounts: {
            "create_user": lambda u, p: None if u == "taken" else 7,
            "get_user_id": lambda u: 7 if u == "zainab" else None,
            "check_password": lambda u, p: 7 if (u, p) == ("zainab", PASSWORD) else None,
        },
        totp_service: {
            "create_secret": lambda user_id: f"otpauth://totp/A:b?secret={'ABCDEFGH' * 4}&issuer=A",
            "verify_totp": verify_totp,
            "is_totp_enabled": lambda user_id: state.enabled,
        },
        protection: {
            "create_backup_codes": lambda user_id: ["code-one", "code-two"],
            "use_backup_code": lambda user_id, code: code == "code-one",
            "is_locked": lambda user_id: state.locked,
            "record_attempt": record_attempt,
        },
        risk: {
            "is_known_device": lambda user_id, token: token in state.tokens,
            "remember_device": remember_device,
            "renew_device": lambda user_id, token: None,
            "log_event": lambda user_id, event, ip: state.events.append((user_id, event, ip)),
        },
    }
    for module, functions in fakes.items():
        for name, fake in functions.items():
            monkeypatch.setattr(module, name, fake)
    return state


@pytest.fixture
def app(state):
    return create_app({"TESTING": True, "WTF_CSRF_ENABLED": False})


@pytest.fixture
def client(app):
    return app.test_client()


def register(client, username="zainab", password=PASSWORD, confirm=PASSWORD):
    return client.post("/register", data={"username": username, "password": password, "confirm": confirm})


def login(client, password=PASSWORD):
    return client.post("/login", data={"username": "zainab", "password": password})


def test_full_journey(client):
    assert register(client).location == "/setup"

    page = client.get("/setup").text
    assert "data:image/svg+xml;base64," in page
    assert "ABCD EFGH ABCD EFGH" in page

    page = client.post("/setup", data={"code": "123 456"}).text
    assert "code-one" in page and "code-two" in page
    assert "code-one" not in client.get("/dashboard").text

    assert client.post("/logout").location == "/login"
    assert client.get("/dashboard").location == "/login"

    assert login(client).location == "/login/code"
    assert client.post("/login/code", data={"code": "123456"}).location == "/dashboard"
    assert "zainab" in client.get("/dashboard").text


@pytest.mark.parametrize(
    "form, message",
    [
        ({"username": "a b"}, "3 to 30 letters"),
        ({"password": "short", "confirm": "short"}, "8 to 128"),
        ({"confirm": "different"}, "do not match"),
        ({"password": "Password1!", "confirm": "Password1!"}, "too easy to guess"),
        ({"username": "taken"}, "taken"),
        ({"username": "longenough", "password": "LongEnough", "confirm": "LongEnough"}, "contain your username"),
    ],
)
def test_register_rejects_bad_input(client, form, message):
    response = register(client, **form)
    assert response.status_code == 400
    assert message in response.text
    assert PASSWORD not in response.text


def test_wrong_password(client):
    response = login(client, password="wrong")
    assert response.status_code == 401
    assert "Wrong username or password" in response.text


def test_password_alone_does_not_open_dashboard(client, state):
    state.enabled = True
    login(client)
    assert client.get("/dashboard").location == "/login"


def test_wrong_code_does_not_open_dashboard(client, state):
    state.enabled = True
    login(client)
    assert client.post("/login/code", data={"code": "000000"}).status_code == 401
    assert client.get("/dashboard").location == "/login"


def test_password_alone_cannot_link_a_new_phone(client, state):
    state.enabled = True
    login(client)
    assert client.get("/setup").location == "/login/code"
    assert client.post("/setup", data={"code": "123456"}).location == "/login/code"


def test_unfinished_setup_cannot_be_skipped(client):
    login(client)
    assert client.get("/login/code").location == "/setup"
    assert client.post("/login/backup-code", data={"code": "code-one"}).location == "/setup"


def test_backup_code_login(client, state):
    state.enabled = True
    login(client)
    assert client.post("/login/backup-code", data={"code": "nope"}).status_code == 401
    assert client.post("/login/backup-code", data={"code": "code-one"}).location == "/dashboard"
    assert "Backup code" in client.get("/dashboard").text


def test_locked_account(client, state):
    state.enabled = True
    login(client)
    state.locked = True
    response = client.post("/login/code", data={"code": "123456"})
    assert response.status_code == 429
    assert "locked" in response.text
    assert login(client).status_code == 429
    assert client.get("/dashboard").location == "/login"


def test_code_pages_need_the_password_first(client):
    for path in ("/setup", "/login/code", "/login/backup-code", "/dashboard"):
        assert client.get(path).location == "/login"


def test_pages_are_not_cached(client):
    register(client)
    assert client.get("/setup").headers["Cache-Control"] == "no-store"


def event_names(state):
    return [event for _, event, _ in state.events]


def know_this_device(client, state):
    state.tokens.append("known")
    client.set_cookie("device_7", "known")


def test_new_device_locks_after_three_failures(client, state):
    state.enabled = True
    assert login(client, "wrong").status_code == 401
    assert login(client, "wrong").status_code == 401
    assert login(client, "wrong").status_code == 429
    assert event_names(state) == ["password_failed"] * 3 + ["account_locked"]
    # Even the right password gets no further, and nothing hints that it is right.
    assert login(client).status_code == 429


def test_known_device_locks_after_five_failures(client, state):
    state.enabled = True
    know_this_device(client, state)
    for _ in range(4):
        assert login(client, "wrong").status_code == 401
    assert login(client, "wrong").status_code == 429


def test_passwords_and_codes_count_together(client, state):
    state.enabled = True
    login(client, "wrong")
    login(client)
    assert client.post("/login/code", data={"code": "000000"}).status_code == 401
    assert client.post("/login/backup-code", data={"code": "nope"}).status_code == 429
    assert [kind for kind, _, _ in state.attempts] == ["password", "totp", "backup_code"]


def test_right_password_does_not_reset_wrong_codes(client, state):
    """Someone with a stolen password must not get endless tries at the code."""
    state.enabled = True
    statuses = []
    for _ in range(3):
        login(client)
        statuses.append(client.post("/login/code", data={"code": "000000"}).status_code)
    assert statuses == [401, 401, 429]


def test_finishing_a_login_resets_failures(client, state):
    state.enabled = True
    login(client, "wrong")
    login(client)
    client.post("/login/code", data={"code": "123456"})
    assert state.failures == 0
    assert state.attempts[-1][:2] == ("totp", True)


def test_unknown_username_is_logged_without_an_account(client, state):
    response = client.post("/login", data={"username": "nobody", "password": "x"})
    assert response.status_code == 401
    assert state.events == [(None, "password_failed", "127.0.0.1")]
    assert state.attempts == []


def test_new_device_alert_appears_once(app, client, state):
    state.enabled = True
    login(client)
    response = client.post("/login/code", data={"code": "123456"})
    cookie = response.headers.getlist("Set-Cookie")
    device = next(c for c in cookie if c.startswith("device_7="))
    assert "HttpOnly" in device and "SameSite=Lax" in device
    assert "Security alert" in client.get("/dashboard").text
    assert "new_device" in event_names(state)

    client.post("/logout")
    login(client)
    client.post("/login/code", data={"code": "123456"})
    assert "Security alert" not in client.get("/dashboard").text
    assert event_names(state).count("new_device") == 1


def test_first_setup_is_not_a_new_device_alert(client, state):
    register(client)
    client.post("/setup", data={"code": "123456"})
    assert "Security alert" not in client.get("/dashboard").text
    assert event_names(state) == ["registered", "two_factor_enabled", "login"]


def test_cookies_are_secure_on_https(state):
    app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False, "SESSION_COOKIE_SECURE": True})
    client = app.test_client()
    state.enabled = True
    client.post("/login", base_url="https://localhost", data={"username": "zainab", "password": PASSWORD})
    response = client.post("/login/code", base_url="https://localhost", data={"code": "123456"})
    cookies = response.headers.getlist("Set-Cookie")
    assert len(cookies) == 2
    assert all("Secure" in cookie for cookie in cookies)


def test_password_step_expires(client, state, monkeypatch):
    state.enabled = True
    login(client)
    monkeypatch.setattr(app_module, "PENDING_SECONDS", -1)
    assert client.post("/login/code", data={"code": "123456"}).location == "/login"
    assert "took too long" in client.get("/login").text


def test_missing_account_is_not_reported_as_a_timeout(client, state, monkeypatch):
    register(client)
    monkeypatch.setattr(accounts, "get_user_id", lambda username: None)
    assert client.post("/setup", data={"code": "123456"}).location == "/login"
    page = client.get("/login").text
    assert "no longer in the database" in page
    assert "took too long" not in page


def test_session_ends_if_the_account_is_gone(client, state, monkeypatch):
    register(client)
    client.post("/setup", data={"code": "123456"})
    monkeypatch.setattr(accounts, "get_user_id", lambda username: None)
    assert client.get("/dashboard").location == "/login"
