"""The full journey through the modules as they are now, with CSRF switched on.

Nothing is faked here. While totp_service is temporary the code is 123456;
once the real one is merged, the codes come from the key on the setup page,
exactly as a phone would make them.
"""

import re
import time
import uuid

import pyotp
import pytest

import totp_service
from app import create_app

PASSWORD = "correct horse battery"


def submit(client, path, **fields):
    """Open the page, then send its form with the CSRF token found in it."""
    token = re.search(r'name="csrf_token" value="([^"]+)"', client.get(path).text).group(1)
    return client.post(path, data={"csrf_token": token, **fields})


def log_out(client):
    token = re.search(r'name="csrf_token" value="([^"]+)"', client.get("/dashboard").text).group(1)
    return client.post("/logout", data={"csrf_token": token})


def phone_code(key, steps_ahead=0):
    if getattr(totp_service, "TEMPORARY", None):
        return "123456"
    return pyotp.TOTP(key).at(int(time.time()) + 30 * steps_ahead)


@pytest.fixture
def app():
    return create_app({"TESTING": True})


@pytest.fixture
def username():
    return f"user-{uuid.uuid4().hex[:8]}"


def test_register_set_up_log_out_and_log_in_again(app, username):
    client = app.test_client()

    response = submit(client, "/register", username=username, password=PASSWORD, confirm=PASSWORD)
    assert response.location == "/setup"

    page = client.get("/setup").text
    key = re.search(r'class="mono key">([^<]+)<', page).group(1).replace(" ", "")
    page = submit(client, "/setup", code=phone_code(key)).text
    backup_codes = re.findall(r"<li>([^<]+)</li>", page.split('id="codes"')[1].split("</ul>")[0])
    assert len(backup_codes) == 8
    assert username in client.get("/dashboard").text

    assert log_out(client).location == "/login"
    assert client.get("/dashboard").location == "/login"

    # The next step's code, because the one used for setup may not be used again.
    response = submit(client, "/login", username=username, password=PASSWORD)
    assert response.location == "/login/code"
    response = submit(client, "/login/code", code=phone_code(key, steps_ahead=1))
    assert response.location == "/dashboard"
    page = client.get("/dashboard").text
    assert username in page
    assert "Security alert" not in page

    # A second browser, without the phone.
    other = app.test_client()
    submit(other, "/login", username=username, password=PASSWORD)
    response = submit(other, "/login/backup-code", code=backup_codes[0])
    assert response.location == "/dashboard"
    assert "Security alert" in other.get("/dashboard").text


def test_username_can_be_registered_once(app, username):
    form = {"password": PASSWORD, "confirm": PASSWORD}
    assert submit(app.test_client(), "/register", username=username, **form).status_code == 302
    response = submit(app.test_client(), "/register", username=username.upper(), **form)
    assert response.status_code == 400
    assert "taken" in response.text


@pytest.mark.parametrize(
    "path", ["/register", "/login", "/setup", "/login/code", "/login/backup-code", "/logout"]
)
def test_forms_without_a_csrf_token_are_refused(app, path):
    response = app.test_client().post(path, data={"username": "someone", "password": PASSWORD})
    assert response.status_code == 400
    assert "This form has expired" in response.text
