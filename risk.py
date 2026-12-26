"""New-device checks and logs. Owner: Zoya.

Temporary version: keeps devices in memory. Delete TEMPORARY when the real
code replaces it.
"""

import secrets

TEMPORARY = "Logins and failures are not recorded."

_devices = set()  # (user_id, token)


def is_known_device(user_id, token):
    """Return True if this device token was remembered for the user."""
    return (user_id, token) in _devices


def remember_device(user_id):
    """Return a new random token. The app puts it in the device cookie."""
    token = secrets.token_urlsafe(32)
    _devices.add((user_id, token))
    return token


def log_event(user_id, event, ip):
    """Record a login event. Never pass passwords, codes or secrets.

    `user_id` is None when someone tries a username that does not exist.
    Events: registered, two_factor_enabled, login, logout, new_device,
    password_failed, totp_failed, backup_code_failed, account_locked.
    """
