"""TOTP secrets and code checking. Owner: Adeena.

TEMPORARY: fixed answers so screen work can start. Replace before merging.
"""


def create_secret(user_id):
    """Return the otpauth:// URI to show as a QR code."""
    return "otpauth://totp/TwoFactorDemo:demo?secret=JBSWY3DPEHPK3PXP&issuer=TwoFactorDemo"


def verify_totp(user_id, code):
    """Return True if the code is valid and not already used."""
    return code == "123456"
