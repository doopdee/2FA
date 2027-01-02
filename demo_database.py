"""Shows what someone who steals the database would see. Changes nothing.

Run it after creating an account in the app: python demo_database.py
"""

from dotenv import load_dotenv

import db

TABLES = ("users", "backup_codes", "attempts", "devices", "login_events")
LAST_ROWS = 8


def main():
    load_dotenv()
    if not db.database_url() and not db.database_path().exists():
        print("There is no database yet. Start the app and create an account first.")
        return
    with db.connect() as conn:
        for table in TABLES:
            rows = conn.execute(
                f"SELECT * FROM {table} ORDER BY id DESC LIMIT ?", (LAST_ROWS,)
            ).fetchall()
            print(f"\n{table} (newest first)")
            for row in rows or ():
                print("  " + ", ".join(f"{name}={str(row[name])[:44]}" for name in row.keys()))
            if not rows:
                print("  empty")


if __name__ == "__main__":
    main()
