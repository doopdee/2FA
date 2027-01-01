"""New-device checks and logs. Owner: Zoya. Written by Waleed.

A known browser holds a long random token in a cookie. The database keeps only
the SHA-256 hash of it, so a stolen database cannot be used to pose as a known
device. A fast hash is enough here: unlike a password, a 256 bit random token
cannot be guessed.
"""

import hashlib
import secrets
import time

import db

# The same 90 days as DEVICE_COOKIE_SECONDS in app.py.
DEVICE_SECONDS = 90 * 24 * 60 * 60


def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def is_known_device(user_id, token):
    """Return True if this device completed a login in the last 90 days.

    Only looks. This also runs after a wrong password or code, which must not
    renew the 90 days; `renew_device` does that.
    """
    with db.connect() as conn:
        found = conn.execute(
            "SELECT 1 FROM devices WHERE user_id = ? AND token_hash = ? AND last_seen > ?",
            (user_id, _hash(token), int(time.time()) - DEVICE_SECONDS),
        ).fetchone()
    return found is not None


def renew_device(user_id, token):
    """Restart the 90 days. Call it only after both login steps succeeded."""
    with db.connect() as conn:
        conn.execute(
            "UPDATE devices SET last_seen = ? WHERE user_id = ? AND token_hash = ?",
            (int(time.time()), user_id, _hash(token)),
        )


def remember_device(user_id):
    """Return a new random token. The app puts it in the device cookie.

    Also deletes the user's expired devices, which can never be used again.
    """
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    with db.connect() as conn:
        conn.execute(
            "DELETE FROM devices WHERE user_id = ? AND last_seen <= ?",
            (user_id, now - DEVICE_SECONDS),
        )
        conn.execute(
            "INSERT INTO devices (user_id, token_hash, last_seen) VALUES (?, ?, ?)",
            (user_id, _hash(token), now),
        )
    return token


def log_event(user_id, event, ip):
    """Record a login event. Never pass passwords, codes or secrets.

    `user_id` is None when someone tries a username that does not exist.
    Events: registered, two_factor_enabled, login, logout, new_device,
    password_failed, totp_failed, backup_code_failed, account_locked.
    """
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO login_events (user_id, event, ip, created_at) VALUES (?, ?, ?, ?)",
            (user_id, event, ip, int(time.time())),
        )
