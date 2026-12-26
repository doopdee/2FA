"""Create .env with new random keys. Never replaces an existing file."""

import secrets
from pathlib import Path

from cryptography.fernet import Fernet

ENV_FILE = Path(__file__).with_name(".env")


def main():
    try:
        with ENV_FILE.open("x", encoding="utf-8") as file:
            file.write(f"SECRET_KEY={secrets.token_hex(32)}\n")
            file.write(f"TOTP_ENCRYPTION_KEY={Fernet.generate_key().decode()}\n")
    except FileExistsError:
        print(".env already exists, so it was left unchanged.")
    else:
        print("Created .env with new keys. Do not share it or commit it.")


if __name__ == "__main__":
    main()
