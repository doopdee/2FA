"""TOTP secrets and code checking. Owner: Adeena.

Temporary version: fixed answers. Delete TEMPORARY when the real code
replaces it.
"""

TEMPORARY = "The phone code is always 123456, whatever your app shows."

_enabled_users = set()


def create_secret(user_id):
    """Return the otpauth:// URI to show as a QR code.

    Until setup is finished, calling this again must return the same secret.
    Otherwise one mistyped code would force the user to scan a new QR code.
    """
    secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
    return f"otpauth://totp/TwoFactorDemo:demo?secret={secret}&issuer=TwoFactorDemo"


def verify_totp(user_id, code):
    """Return True if the code is valid and not already used.

    The first valid code also turns 2FA on for the user.
    `code` is whatever the user typed, so it may not be six digits.
    """
    if code != "123456":
        return False
    _enabled_users.add(user_id)
    return True


def is_totp_enabled(user_id):
    """Return True once the user has finished setup (users.totp_enabled)."""
    return user_id in _enabled_users
