# Two Factor Authentication

Information Security project, Beaconhouse National University, Fall 2026.
A login system that needs a password and a TOTP code from an authenticator app.

**Status:** the screens, database and accounts are finished. The other modules
are still temporary versions; the app lists them at the bottom of each page
until the real code replaces them.

## Setup

You need [Python](https://www.python.org/downloads/) 3.11 or newer, Git, and access to this repository.

1. Get the code:

   ```powershell
   git clone https://github.com/doopdee/2FA.git
   cd 2FA
   ```

2. Install the packages into a virtual environment:

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\python -m pip install -r requirements.txt
   ```

3. Create `.env` with your own secret keys:

   ```powershell
   .\.venv\Scripts\python make_env.py
   ```

4. Start the app, then open http://127.0.0.1:5000:

   ```powershell
   .\.venv\Scripts\python app.py
   ```

Press Ctrl+C to stop it. On macOS or Linux, use `python3 -m venv .venv` in step 2
and `./.venv/bin/python` instead of `.\.venv\Scripts\python`.

After pulling new code, run the `pip install` line again in case the packages changed.

## Try the full journey

1. Choose **Create an account** and pick a username and password.
2. Scan the QR code with an authenticator app and type the six digit code.
3. Save the backup codes. They are shown only once.
4. Log out, then log in with your password and a new code.
5. Log in from a second browser to see the security alert.

While the modules are temporary, the phone code is always `123456`, the backup
code is `DEMO-0001` and accounts never lock. Accounts are saved in
`instance/app.db`, but phone setup is forgotten when the app stops, so you will be
asked to link your phone again. Delete that file to start with an empty database.

## Run the tests

```powershell
.\.venv\Scripts\python -m pytest
```

- `tests/test_journey.py` runs the whole journey on the modules as they are, with CSRF on.
  It must still pass after each merge.
- `tests/test_accounts.py` checks the database, password storage, SQL injection and sessions.
- `tests/test_screens.py` checks how the app uses each module: lockout, devices and logs.

## If something goes wrong

| Problem | Fix |
| :-- | :-- |
| `SECRET_KEY is not set` | Run step 3. |
| `No module named ...` | Run the `pip install` line in step 2 again. |
| Every phone code is rejected | Set the phone and computer clocks to automatic time. |
| "This form has expired" | Reload the page. Cookies must be allowed. |
| Login keeps returning to the first page | Remove `USE_HTTPS` from `.env` unless the site runs on HTTPS. |

## For the team: replacing a temporary module

Keep the function names and what they return, and delete the module's `TEMPORARY` line.
The details are written under each function.

| File | Owner | Functions |
| :-- | :-- | :-- |
| `app.py`, `templates/`, `static/` | Zainab | Screens; calls everything below |
| `db.py` | Waleed | `init_db()` creates missing tables; runs at every start |
| `accounts.py` | Waleed | `create_user` → id, or `None` if taken<br>`get_user_id` → id or `None`<br>`check_password` → id or `None` |
| `totp_service.py` | Adeena | `create_secret` → `otpauth://` URI, the same one until setup is finished<br>`verify_totp` → `True`/`False`; the first right code turns 2FA on<br>`is_totp_enabled` → `True`/`False` |
| `protection.py` | Aleeza | `create_backup_codes` → list of 8 codes<br>`use_backup_code`, `is_locked` → `True`/`False`<br>`record_attempt` → nothing |
| `risk.py` | Zoya | `is_known_device` → `True`/`False`<br>`remember_device` → new token<br>`log_event` → nothing |

`init_db`, `get_user_id` and `is_totp_enabled` were not in the original plan. The app needs them.

How the app uses them:

- The limit passed to `record_attempt` is 5 on a known device and 3 on a new one.
- A success is recorded only after the second step. Otherwise someone with a stolen
  password could reset the count and keep guessing codes.
- Usernames are lowercased before they reach any module.
- The app sets the device cookie. `risk.py` creates the token and stores its hash.
- Open the database with `with db.connect() as conn:`. It saves, closes and undoes
  errors for you. Pass values through `?`, never inside the SQL text.
- All times in the database are whole seconds: `int(time.time())`.
- The database path comes from `DATABASE_PATH`; the tests point it at a throwaway file.

## Git workflow

1. Work on your own branch, for example `adeena-totp`.
2. Pull the latest `main` into your branch before starting.
3. Commit small changes often and push at the end of each session.
4. Open a pull request; one teammate checks it before it is merged.
5. Never commit `.env`, the database or the virtual environment.

Merge order: database and accounts, TOTP, backup codes and lockout, new-device checks.
