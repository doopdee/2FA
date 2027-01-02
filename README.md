# Two Factor Authentication

Information Security project, Beaconhouse National University, Fall 2026.
A login system that needs a password and a TOTP code from an authenticator app.

**Status:** every module is finished and connected.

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
2. Scan the QR code from inside an authenticator app, not with the phone's camera app, and type
   the six digit code it shows.
3. Save the backup codes. They are shown only once.
4. Log out, then log in with your password and a new code.
5. Log in from a second browser to see the security alert.

The code used in step 2 cannot be used again, so wait for a new one before step 4.
Accounts are saved in `instance/app.db`. Delete that file to start with an empty database.

## Put it on Vercel

Vercel runs several copies of the site, and they do not share files. All of them must use one
Postgres database, or an account made on one copy is missing on the next.

1. In the Vercel project, open **Storage**, create a Postgres database such as Neon, and connect
   it to the project. Check that this added `DATABASE_URL` under **Environment Variables**.
2. In the same place, check that `SECRET_KEY` and `TOTP_ENCRYPTION_KEY` are set, and set
   `USE_HTTPS` to `1`. Do not change the two keys later: a new `TOTP_ENCRYPTION_KEY` breaks every
   linked phone.
3. Deploy again. The tables are created when the site starts.

## Demo scripts

```powershell
.\.venv\Scripts\python demo_guessing.py
.\.venv\Scripts\python demo_database.py
```

- `demo_guessing.py` shows guessing being stopped. It uses its own throwaway database.
- `demo_database.py` prints what is stored: no readable passwords, backup codes or secrets.

## Run the tests

```powershell
.\.venv\Scripts\python -m pytest
```

- `tests/test_journey.py` runs the whole journey on the modules as they are, with CSRF on.
  It must still pass after each merge.
- `tests/test_accounts.py` checks the database, password storage, SQL injection and sessions.
- `tests/test_passwords.py` checks which new passwords are refused.
- `tests/test_totp.py` checks phone codes, reuse and secret encryption.
- `tests/test_risk.py` checks known devices, the new-device alert and the login log.
- `tests/test_postgres.py` checks the shared database. It is skipped unless `TEST_DATABASE_URL`
  is the address of a Postgres server for testing.
- `tests/test_screens.py` checks how the app uses each module: lockout, devices and logs.

## If something goes wrong

| Problem | Fix |
| :-- | :-- |
| `SECRET_KEY is not set` | Run step 3. |
| `DATABASE_URL is not set` | Follow "Put it on Vercel". |
| `No module named ...` | Run the `pip install` line in step 2 again. |
| Every phone code is rejected | Set the phone and computer clocks to automatic time. |
| The phone shows a long key, no six digit code | The camera app opened a passwords app. Scan from inside an authenticator app. |
| "This form has expired" | Reload the page. Cookies must be allowed. |
| Login keeps returning to the first page | Remove `USE_HTTPS` from `.env` unless the site runs on HTTPS. |

## How the modules fit together

Keep the function names and what they return. The details are written under each function.

| File | Owner | Functions |
| :-- | :-- | :-- |
| `app.py`, `templates/`, `static/` | Zainab | Screens; calls everything below |
| `db.py` | Waleed | `init_db()` creates missing tables; runs at every start |
| `accounts.py` | Waleed | `create_user` → id, or `None` if taken<br>`get_user_id` → id or `None`<br>`check_password` → id or `None` |
| `passwords.py`, `common_passwords.txt` | Shared | `password_problem` → message, or `None` if the password is fine |
| `totp_service.py` | Adeena | `create_secret` → `otpauth://` URI, the same one until setup is finished<br>`verify_totp` → `True`/`False`; the first right code turns 2FA on<br>`is_totp_enabled` → `True`/`False` |
| `protection.py` | Aleeza | `create_backup_codes` → list of 8 codes<br>`use_backup_code`, `is_locked` → `True`/`False`<br>`record_attempt` → nothing |
| `risk.py` | Zoya | `is_known_device` → `True`/`False`<br>`remember_device` → new token<br>`renew_device` → nothing<br>`log_event` → nothing |

`init_db`, `get_user_id` and `is_totp_enabled` were not in the original plan. The app needs them.

How the app uses them:

- The limit passed to `record_attempt` is 5 on a known device and 3 on a new one.
- A success is recorded only after the second step. Otherwise someone with a stolen
  password could reset the count and keep guessing codes.
- Usernames are lowercased before they reach any module.
- The app sets the device cookie. `risk.py` creates the token and stores its hash.
- The server forgets a device 90 days after its last completed login; failed logins do not
  renew it. The browser drops the cookie 90 days after it was set, whichever comes first.
- Open the database with `with db.connect() as conn:`. It saves, closes and undoes
  errors for you. Pass values through `?`, never inside the SQL text.
- All times in the database are whole seconds: `int(time.time())`.
- If `DATABASE_URL` is set, the data is in that Postgres database, so SQL must work on both.
- Otherwise the database path comes from `DATABASE_PATH`; the tests point it at a throwaway file.

## Git workflow

1. Work on your own branch, for example `adeena-totp`.
2. Pull the latest `main` into your branch before starting.
3. Commit small changes often and push at the end of each session.
4. Open a pull request; one teammate checks it before it is merged.
5. Never commit `.env`, the database or the virtual environment.

Merge order: database and accounts, TOTP, backup codes and lockout, new-device checks.
