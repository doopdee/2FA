"""Shows guessing being stopped. Uses a throwaway database."""
import os
import tempfile

# Set before using db, so the real database is never touched.
os.environ["DATABASE_PATH"] = os.path.join(tempfile.mkdtemp(), "demo.db")
os.environ["DATABASE_URL"] = ""

import db
import protection as p

db.init_db()
with db.connect() as conn:
    conn.execute("INSERT INTO users (id, username, password_hash) VALUES (1, 'demo', 'x')")

print("Backup code test")
code = p.create_backup_codes(1)[0]
print("  first use: ", p.use_backup_code(1, code))
print("  second use:", p.use_backup_code(1, code))

print("Guessing test")
for attempt in range(1, 11):
    if p.is_locked(1):
        print(f"  attempt {attempt}: BLOCKED, account locked")
        break
    p.record_attempt(1, "password", True)  # attacker knows the password
    p.record_attempt(1, "backup_code", p.use_backup_code(1, "00000-00000"))
    print(f"  attempt {attempt}: wrong code")