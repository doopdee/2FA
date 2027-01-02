"""Decides whether a new password is too easy to guess.

There is no rule about capitals, numbers or symbols. People meet such rules in
predictable ways (Password1!), so NIST SP 800-63B advises against them and asks
for a minimum length and a check against common passwords instead.
"""

from pathlib import Path

MIN_LENGTH = 8
MAX_LENGTH = 128

_LINES = Path(__file__).with_name("common_passwords.txt").read_text(encoding="utf-8").splitlines()
COMMON = frozenset(line for line in _LINES if line and not line.startswith("#"))

# Runs along the alphabet, the digits or a keyboard row, in both directions.
_ROWS = ("abcdefghijklmnopqrstuvwxyz", "01234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm")
_RUNS = _ROWS + tuple(row[::-1] for row in _ROWS)

_LOOKALIKES = str.maketrans("@4301!5$7", "aaeoiisst")
_MAX_EXTRA = 4  # Password1! is still "password"; a longer addition is worth something


def _is_common(password):
    """`password` is lowercase. Also finds common words with small changes."""
    start, end = 0, len(password)
    while start < end and not password[start].isalpha():
        start += 1
    while end > start and not password[end - 1].isalpha():
        end -= 1
    forms = {password, password.translate(_LOOKALIKES)}
    if len(password) - (end - start) <= _MAX_EXTRA:
        word = password[start:end]
        forms |= {word, word.translate(_LOOKALIKES)}
    return not forms.isdisjoint(COMMON)


def password_problem(username, password):
    """Return what is wrong with a new password, or None. `username` is lowercase."""
    if not MIN_LENGTH <= len(password) <= MAX_LENGTH:
        return f"Use a password of {MIN_LENGTH} to {MAX_LENGTH} characters."
    lowered = password.lower()
    if username in lowered:
        return "Use a password that does not contain your username."
    if len(set(lowered)) < 4 or any(lowered in run for run in _RUNS) or _is_common(lowered):
        return "That password is too easy to guess. Try three or four random words."
    return None
