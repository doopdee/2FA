"""Which new passwords are refused as too easy to guess."""

import pytest

from passwords import COMMON, password_problem


@pytest.mark.parametrize(
    "password",
    [
        "password", "PASSWORD", "Password1!", "P@ssw0rd", "Pa$$w0rd123", "!!password!!",
        "12345678", "87654321", "23456789", "abcdefgh", "hgfedcba", "sdfghjkl",
        "aaaaaaaa", "abababab", "iloveyou", "Welcome2026", "Pakistan123", "trustno1", "qwerty123",
    ],
)
def test_easy_passwords_are_refused(password):
    assert "too easy" in password_problem("zainab", password)


@pytest.mark.parametrize(
    "password",
    [
        "correct horse battery",
        "purple monkey dishwasher",  # common words are fine when there are several
        "dragon84719203",
        "vK9#tq2L",
        "nvgwpkzj",  # no capitals, numbers or symbols needed
        "پاسورڈ بہت لمبا",
    ],
)
def test_other_passwords_are_accepted(password):
    assert password_problem("zainab", password) is None


def test_length_limits():
    assert "8 to 128" in password_problem("zainab", "vK9#tq2")
    assert "8 to 128" in password_problem("zainab", "vK9#tq2L" * 16 + "x")
    assert password_problem("zainab", "vK9#tq2L" * 16) is None


def test_username_inside_the_password_is_refused():
    assert "contain your username" in password_problem("zainab", "my-Zainab-login")


def test_list_is_lowercase_or_it_would_never_match():
    assert len(COMMON) > 100
    assert all(entry == entry.lower().strip() for entry in COMMON)
