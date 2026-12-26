"""Backup codes and lockout. Owner: Aleeza.

Temporary version: fixed answers. Delete TEMPORARY when the real code
replaces it.
"""

TEMPORARY = "The backup code is always DEMO-0001, and accounts never lock."


def create_backup_codes(user_id):
    """Return 8 new codes in plain text, to be shown once."""
    return [f"DEMO-000{n}" for n in range(1, 9)]


def use_backup_code(user_id, code):
    """Return True if the code is valid; it cannot be used again."""
    return code == "DEMO-0001"


def is_locked(user_id):
    """Return True while the account is temporarily locked."""
    return False


def record_attempt(user_id, kind, success, limit):
    """Store an attempt; lock the account after `limit` failures.

    `kind` is "password", "totp" or "backup_code". Count failures of all
    kinds together, since the last success. The app records a success only
    after the second step, so a right password alone does not clear them.
    """
