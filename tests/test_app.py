import pytest

from app import create_app


def test_home_page_loads():
    client = create_app({"TESTING": True, "SECRET_KEY": "test-only"}).test_client()
    response = client.get("/")
    assert response.status_code == 200
    assert b"Two Factor Authentication" in response.data


def test_app_refuses_to_start_without_secret_key():
    with pytest.raises(RuntimeError):
        create_app({"SECRET_KEY": None})
