"""New-device checks and logs. Owner: Zoya.

TEMPORARY: fixed answers so screen work can start. Replace before merging.
"""


def is_known_device(user_id, token):
    """Return True if this device token was remembered for the user."""
    return False


def remember_device(user_id):
    """Return a new random token to store in a secure cookie."""
    return "demo-device-token"


def log_event(user_id, event, ip):
    """Record a login event. Never pass passwords, codes or secrets."""
    return None
