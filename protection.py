import secrets
import time

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

import db  

LOCK_SECONDS = 5 * 60
ph = PasswordHasher()


def _clean(code):
    return code.strip().replace("-", "").replace(" ", "").lower()


def create_backup_codes(user_id):
    """Make 8 new codes. Old ones stop working. Show the result only once."""
    codes = [secrets.token_hex(5) for _ in range(8)]
    hashes = [ph.hash(c) for c in codes]
    with db.connect() as conn:
        conn.execute("DELETE FROM backup_codes WHERE user_id = ?", (user_id,))
        conn.executemany(
            "INSERT INTO backup_codes (user_id, code_hash) VALUES (?, ?)",
            [(user_id, h) for h in hashes],
        )
    return [f"{c[:5]}-{c[5:]}" for c in codes]


def use_backup_code(user_id, code):
    """True only if the code is correct and has never been used."""
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT id, code_hash FROM backup_codes WHERE user_id = ? AND used_at IS NULL",
            (user_id,),
        ).fetchall()
    for row in rows:
        try:
            ph.verify(row["code_hash"], _clean(code))
        except VerifyMismatchError:
            continue
        with db.connect() as conn:
            cur = conn.execute(
                "UPDATE backup_codes SET used_at = ? WHERE id = ? AND used_at IS NULL",
                (int(time.time()), row["id"]),
            )
            return cur.rowcount == 1
    return False


def is_locked(user_id):
    with db.connect() as conn:
        row = conn.execute(
            "SELECT locked_until FROM users WHERE id = ?", (user_id,)
        ).fetchone()
    return bool(row and row["locked_until"] and row["locked_until"] > int(time.time()))


def record_attempt(user_id, kind, success, limit=5):
    """kind is 'password', 'totp' or 'backup_code'. Locks after `limit` failures."""
    if user_id is None:  # unknown username: there is no account to lock
        return
    now = int(time.time())
    with db.connect() as conn:
        # Changes nothing, but locks the user's row, so failures that arrive
        # together are counted one after another and cannot miss each other.
        conn.execute("UPDATE users SET locked_until = locked_until WHERE id = ?", (user_id,))
        conn.execute(
            "INSERT INTO attempts (user_id, kind, success, created_at) VALUES (?, ?, ?, ?)",
            (user_id, kind, int(success), now),
        )
        if success:
            return
        # Count failures since the last full login or the end of the last lock.
        # A correct password alone does NOT reset the count.
        failures = conn.execute(
            """SELECT COUNT(*) AS total FROM attempts
               WHERE user_id = ? AND success = 0
                 AND created_at >= COALESCE((SELECT locked_until FROM users WHERE id = ?), 0)
                 AND id > COALESCE((SELECT MAX(id) FROM attempts
                                    WHERE user_id = ? AND success = 1
                                      AND kind IN ('totp', 'backup_code')), 0)""",
            (user_id, user_id, user_id),
        ).fetchone()["total"]
        if failures >= limit:
            conn.execute(
                "UPDATE users SET locked_until = ? WHERE id = ?",
                (now + LOCK_SECONDS, user_id),
            )
