"""Runs before the app is imported: tests must never touch the real data."""

import os
import tempfile

from cryptography.fernet import Fernet

_folder = tempfile.TemporaryDirectory(prefix="2fa-tests-", ignore_cleanup_errors=True)
os.environ["DATABASE_PATH"] = os.path.join(_folder.name, "test.db")
os.environ["DATABASE_URL"] = ""  # never the shared database, even if .env has one
os.environ.pop("VERCEL", None)
os.environ["SECRET_KEY"] = "test-only"
os.environ["TOTP_ENCRYPTION_KEY"] = Fernet.generate_key().decode()
