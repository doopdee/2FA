import pytest

from app import create_app


def test_home_page_loads():
    client = create_app({"TESTING": True}).test_client()
    response = client.get("/")
    assert response.status_code == 200
    assert "Two Factor Authentication" in response.text


def test_app_refuses_to_start_without_secret_key():
    with pytest.raises(RuntimeError):
        create_app({"SECRET_KEY": None})


def test_unknown_page():
    response = create_app({"TESTING": True}).test_client().get("/nope")
    assert response.status_code == 404
    assert "Page not found" in response.text


def test_security_headers():
    headers = create_app({"TESTING": True}).test_client().get("/").headers
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert headers["X-Content-Type-Options"] == "nosniff"
