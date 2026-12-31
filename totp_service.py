"""TOTP secrets and code checking. Owner: Adeena.

Secrets are encrypted before they are saved. The key is read from the
TOTP_ENCRYPTION_KEY environment variable, never from the code.
"""

import hmac
import os
import time

import pyotp
from cryptography.fernet import Fernet

import db

ISSUER = "TwoFactorDemo"
STEP_SECONDS = 30


def _cipher():
    key = os.environ.get("TOTP_ENCRYPTION_KEY")
    if not key:
        raise RuntimeError("TOTP_ENCRYPTION_KEY is not set")
    try:
        return Fernet(key)
    except ValueError:
        raise RuntimeError("TOTP_ENCRYPTION_KEY is invalid") from None


def _get_user(conn, user_id):
    return conn.execute(
        "SELECT username, totp_secret, totp_enabled FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()


def is_totp_enabled(user_id):
    """Return True once the user has finished setup (users.totp_enabled)."""
    # a database error is not caught, so it is never read as "no 2FA needed"
    with db.connect() as conn:
        user = _get_user(conn, user_id)
    return bool(user and user["totp_enabled"])


def create_secret(user_id):
    """Return the otpauth:// URI, with the same secret until setup is finished."""
    cipher = _cipher()
    new_secret = cipher.encrypt(pyotp.random_base32().encode()).decode()

    with db.connect() as conn:
        # only fills an empty secret, so two requests cannot overwrite each other
        conn.execute(
            "UPDATE users SET totp_secret = ? WHERE id = ? "
            "AND totp_enabled = 0 AND totp_secret IS NULL",
            (new_secret, user_id),
        )
        user = _get_user(conn, user_id)

    # an enabled user must never get their secret shown again
    if user is None or user["totp_enabled"]:
        raise ValueError("Setup is not available")

    secret = cipher.decrypt(user["totp_secret"].encode()).decode()
    return pyotp.TOTP(secret).provisioning_uri(name=user["username"], issuer_name=ISSUER)


def verify_totp(user_id, code):
    """Return True only for a correct, unused code. The first one turns 2FA on."""
    # must be exactly six normal digits
    if not (isinstance(code, str) and len(code) == 6 and code.isascii() and code.isdigit()):
        return False
    try:
        with db.connect() as conn:
            user = _get_user(conn, user_id)
            if user is None or not user["totp_secret"]:
                return False
            stored = user["totp_secret"]
            totp = pyotp.TOTP(_cipher().decrypt(stored.encode()).decode())
            current = int(time.time()) // STEP_SECONDS

            # check the current step, then one before and one after
            for step in (current, current - 1, current + 1):
                if not hmac.compare_digest(totp.at(step * STEP_SECONDS), code):
                    continue
                # one atomic update: only one request can claim a time step
                result = conn.execute(
                    "UPDATE users SET last_totp_step = ?, totp_enabled = 1 "
                    "WHERE id = ? AND totp_secret = ? "
                    "AND (last_totp_step IS NULL OR last_totp_step < ?)",
                    (step, user_id, stored, step),
                )
                if result.rowcount == 1:
                    break
            else:
                return False
        # reached only after the change was saved
        return True
    except Exception:
        # any failure means access is not granted
        return False
