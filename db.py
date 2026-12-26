"""Database tables and connection. Owner: Waleed.

How to use it in another module:

    with db.connect() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

Changes are saved when the block ends, or undone if it raises an error.
Always pass values through `?`. Never build SQL from strings: that is what
allows SQL injection.

All times are whole seconds since 1970, the same as int(time.time()).
"""

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

DEFAULT_PATH = Path(__file__).with_name("instance") / "app.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    username       TEXT    NOT NULL UNIQUE,
    password_hash  TEXT    NOT NULL,
    totp_secret    TEXT,                          -- encrypted, NULL until setup starts
    totp_enabled   INTEGER NOT NULL DEFAULT 0 CHECK (totp_enabled IN (0, 1)),
    last_totp_step INTEGER,                       -- last accepted time step
    locked_until   INTEGER                        -- NULL when not locked
);

CREATE TABLE IF NOT EXISTS backup_codes (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT    NOT NULL,
    used_at   INTEGER                             -- NULL until the code is used
);

CREATE TABLE IF NOT EXISTS attempts (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind       TEXT    NOT NULL CHECK (kind IN ('password', 'totp', 'backup_code')),
    success    INTEGER NOT NULL CHECK (success IN (0, 1)),
    created_at INTEGER NOT NULL DEFAULT (CAST(strftime('%s', 'now') AS INTEGER))
);

CREATE TABLE IF NOT EXISTS devices (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT    NOT NULL,
    last_seen  INTEGER NOT NULL DEFAULT (CAST(strftime('%s', 'now') AS INTEGER))
);

CREATE TABLE IF NOT EXISTS login_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER REFERENCES users(id) ON DELETE SET NULL,  -- NULL: unknown username
    event      TEXT    NOT NULL,
    ip         TEXT,
    created_at INTEGER NOT NULL DEFAULT (CAST(strftime('%s', 'now') AS INTEGER))
);

CREATE INDEX IF NOT EXISTS idx_backup_codes_user ON backup_codes (user_id);
CREATE INDEX IF NOT EXISTS idx_attempts_user     ON attempts (user_id, id);
CREATE INDEX IF NOT EXISTS idx_devices_user      ON devices (user_id, token_hash);
"""


def database_path():
    """DATABASE_PATH if it is set (the tests set it), else instance/app.db."""
    return Path(os.environ.get("DATABASE_PATH") or DEFAULT_PATH)


@contextmanager
def connect():
    """Open the database; save on success, undo on error, and always close."""
    conn = sqlite3.connect(database_path())
    try:
        conn.row_factory = sqlite3.Row  # allows row["username"]
        conn.execute("PRAGMA foreign_keys = ON")  # SQLite leaves this off by default
        with conn:
            yield conn
    finally:
        conn.close()


def init_db():
    """Create any missing tables. The app calls this every time it starts."""
    database_path().parent.mkdir(parents=True, exist_ok=True)
    with connect() as conn:
        conn.executescript(SCHEMA)
