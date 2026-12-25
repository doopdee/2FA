"""Backup codes and lockout. Owner: Aleeza.

TEMPORARY: fixed answers so screen work can start. Replace before merging.
"""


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
    """Store an attempt; lock the account after `limit` failures."""
    return None
