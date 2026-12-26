"""Registration and password checking. Owner: Waleed.

Temporary version: keeps accounts in memory. Delete TEMPORARY when the real
code replaces it.
"""

from werkzeug.security import check_password_hash, generate_password_hash

TEMPORARY = "Passwords are not using Argon2id yet."

_users = {}  # username -> (id, password hash)


def create_user(username, password):
    """Return the new user's id, or None if the username is taken."""
    if username in _users:
        return None
    user_id = len(_users) + 1
    _users[username] = (user_id, generate_password_hash(password))
    return user_id


def get_user_id(username):
    """Return the user's id, or None if there is no such user."""
    return _users[username][0] if username in _users else None


def check_password(username, password):
    """Return the user's id if the password is right, else None."""
    if username not in _users:
        return None
    user_id, password_hash = _users[username]
    return user_id if check_password_hash(password_hash, password) else None
