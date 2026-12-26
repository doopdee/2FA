"""Registration and password checking. Owner: Waleed.

Passwords are stored only as Argon2id hashes. Argon2id is slow and uses a lot
of memory on purpose, so guessing from a stolen database is expensive. Every
hash has its own random salt, so equal passwords get different hashes.
"""

import secrets
import sqlite3

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from argon2.low_level import Type

import db

_hasher = PasswordHasher(type=Type.ID)

# Checked when the username does not exist, so that answer takes as long as a
# wrong password and the timing does not reveal which usernames are real.
_DUMMY_HASH = _hasher.hash(secrets.token_hex(16))


def create_user(username, password):
    """Return the new user's id, or None if the username is taken."""
    password_hash = _hasher.hash(password)
    try:
        with db.connect() as conn:
            return conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, password_hash),
            ).lastrowid
    except sqlite3.IntegrityError:
        # The UNIQUE rule decides, so two sign-ups at once cannot both win.
        return None


def get_user_id(username):
    """Return the user's id, or None if there is no such user."""
    with db.connect() as conn:
        row = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
    return row["id"] if row else None


def check_password(username, password):
    """Return the user's id if the password is right, else None."""
    with db.connect() as conn:
        row = conn.execute(
            "SELECT id, password_hash FROM users WHERE username = ?", (username,)
        ).fetchone()

    try:
        _hasher.verify(row["password_hash"] if row else _DUMMY_HASH, password)
    except (VerificationError, InvalidHashError):
        return None
    if row is None:
        return None

    # If the Argon2 settings are raised later, old hashes are upgraded here.
    if _hasher.check_needs_rehash(row["password_hash"]):
        with db.connect() as conn:
            conn.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?",
                (_hasher.hash(password), row["id"]),
            )
    return row["id"]
