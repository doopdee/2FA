# Two Factor Authentication

Information Security project, Beaconhouse National University, Fall 2026.
A login system that needs a password and a TOTP code from an authenticator app.

## Setup (Windows PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Fill in the two keys in `.env` (the commands to generate them are in that file), then:

```powershell
.\.venv\Scripts\python app.py
```

Open http://127.0.0.1:5000. Run the tests with `.\.venv\Scripts\python -m pytest`.

## Who owns what

| Files | Owner |
| :-- | :-- |
| `app.py`, `templates/`, `static/` | Zainab |
| `db.py`, `accounts.py` | Waleed |
| `totp_service.py` | Adeena |
| `protection.py` | Aleeza |
| `risk.py` | Zoya |

The function names in each module are agreed, so keep them unchanged.
The bodies are temporary and return fixed answers until the real code replaces them.

## Git workflow

1. Work on your own branch, for example `adeena-totp`.
2. Pull the latest `main` into your branch before starting.
3. Commit small changes often and push at the end of each session.
4. Open a pull request; one teammate checks it before it is merged.
5. Never commit `.env`, the database or the virtual environment.

Merge order: database and accounts, TOTP, backup codes and lockout, new-device checks.
