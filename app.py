"""Entry point: creates the Flask app and connects every module to the screens.

Session keys:
  pending_user_id  password was right, second step not done yet
  pending_since    when the password step was passed
  user_id          both steps done; only this one opens the dashboard
"""

import io
import os
import re
import time
from base64 import b64encode
from datetime import timedelta
from functools import wraps

import pyotp
import qrcode
from dotenv import load_dotenv
from flask import (
    Flask,
    after_this_request,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_wtf.csrf import CSRFError, CSRFProtect
from qrcode.image.svg import SvgPathImage

import accounts
import db
import passwords
import protection
import risk
import totp_service

load_dotenv()

USERNAME_PATTERN = re.compile(r"[a-z0-9_-]{3,30}")

KNOWN_DEVICE_LIMIT = 5
NEW_DEVICE_LIMIT = 3
DEVICE_COOKIE_SECONDS = 90 * 24 * 60 * 60
PENDING_SECONDS = 10 * 60

csrf = CSRFProtect()


# Small helpers


def read_username():
    """Usernames ignore case, so nobody can register a lookalike "Zainab"."""
    return request.form.get("username", "").strip().lower()


def read_code():
    return request.form.get("code", "").replace(" ", "")


def registration_error(username, password, confirm):
    """Return a message for the first problem found, or None."""
    if not USERNAME_PATTERN.fullmatch(username):
        return "Use 3 to 30 letters, numbers, hyphens or underscores for the username."
    problem = passwords.password_problem(username, password)
    if problem:
        return problem
    if password != confirm:
        return "The two passwords do not match."
    return None


def qr_data_uri(text):
    """Return `text` as a QR code image that can go straight into <img src>."""
    buffer = io.BytesIO()
    qrcode.make(text, image_factory=SvgPathImage, border=2).save(buffer)
    return "data:image/svg+xml;base64," + b64encode(buffer.getvalue()).decode()


def temporary_notes():
    """Return what is still fake, one note per module that is not finished."""
    modules = (db, accounts, totp_service, protection, risk)
    return [m.TEMPORARY for m in modules if getattr(m, "TEMPORARY", None)]


# Logging, lockout and devices


def log(user_id, event):
    risk.log_event(user_id, event, request.remote_addr)


def device_cookie(user_id):
    # One cookie per user, so people sharing a browser do not replace each other's.
    return f"device_{user_id}"


def on_known_device(user_id):
    token = request.cookies.get(device_cookie(user_id))
    return bool(token) and risk.is_known_device(user_id, token)


def remember_this_device(user_id):
    token = risk.remember_device(user_id)

    @after_this_request
    def set_cookie(response):
        response.set_cookie(
            device_cookie(user_id),
            token,
            max_age=DEVICE_COOKIE_SECONDS,
            secure=current_app.config["SESSION_COOKIE_SECURE"],
            httponly=True,
            samesite="Lax",
        )
        return response


def locked_page():
    session.clear()
    return render_template("locked.html"), 429


def record_failure(user_id, kind):
    """Count and log a failure. Return True if the account is now locked."""
    limit = KNOWN_DEVICE_LIMIT if on_known_device(user_id) else NEW_DEVICE_LIMIT
    protection.record_attempt(user_id, kind, False, limit)
    log(user_id, f"{kind}_failed")
    if not protection.is_locked(user_id):
        return False
    log(user_id, "account_locked")
    return True


# Sessions


def start_pending_session(user_id, username):
    session.clear()
    session["pending_user_id"] = user_id
    session["pending_since"] = time.time()
    session["username"] = username


def complete_login(kind, first_login=False):
    """Turn the pending session into a full one after a correct second step.

    A success is recorded only here. If a right password alone cleared the
    failures, someone who stole it could log in again after every few wrong
    codes and never be locked out.
    """
    user_id, username = session["pending_user_id"], session["username"]
    protection.record_attempt(user_id, kind, True, KNOWN_DEVICE_LIMIT)
    session.clear()
    session.permanent = True
    session["user_id"] = user_id
    session["username"] = username
    session["method"] = "Backup code" if kind == "backup_code" else "Authenticator app"

    log(user_id, "login")
    if on_known_device(user_id):
        risk.renew_device(user_id, request.cookies[device_cookie(user_id)])
    else:
        remember_this_device(user_id)
        if not first_login:
            log(user_id, "new_device")
            flash(
                "Security alert: this is the first login from this browser. "
                "If it was not you, someone has your password and your code.",
                "alert",
            )


def account_exists(user_id):
    return accounts.get_user_id(session["username"]) == user_id


def pending_required(view):
    """Allow only users who passed the password step, and are not locked."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" in session:
            return redirect(url_for("dashboard"))
        user_id = session.get("pending_user_id")
        if user_id is None:
            return redirect(url_for("login"))
        if time.time() - session["pending_since"] > PENDING_SECONDS:
            session.clear()
            flash("That took too long. Log in again.")
            return redirect(url_for("login"))
        if not account_exists(user_id):
            session.clear()
            flash("This account is no longer in the database. Create it again.")
            return redirect(url_for("login"))
        if protection.is_locked(user_id):
            return locked_page()
        return view(*args, **kwargs)

    return wrapped


def full_login_required(view):
    """Allow only users who passed both steps."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        if not account_exists(session["user_id"]):
            session.clear()
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("USE_HTTPS") == "1",
        # Logs the user out after 30 minutes without opening a page.
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        # The token lasts as long as the session, so a slow user gets no error.
        WTF_CSRF_TIME_LIMIT=None,
        MAX_CONTENT_LENGTH=16 * 1024,
    )
    if test_config:
        app.config.update(test_config)

    if not app.config["SECRET_KEY"]:
        raise RuntimeError("SECRET_KEY is not set. Run: python make_env.py (see README.md).")

    csrf.init_app(app)
    db.init_db()

    for note in temporary_notes():
        app.logger.warning("Temporary module: %s", note)

    @app.context_processor
    def add_temporary_notes():
        return {"temporary_notes": temporary_notes()}

    @app.after_request
    def add_security_headers(response):
        # Setup keys and backup codes must not stay in the browser cache.
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; object-src 'none'; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        return response

    @app.errorhandler(CSRFError)
    def csrf_failed(error):
        return render_template(
            "error.html",
            title="This form has expired",
            message="Nothing was sent. Open the page again and retry.",
        ), 400

    @app.errorhandler(404)
    def not_found(error):
        return render_template(
            "error.html",
            title="Page not found",
            message="There is nothing at this address.",
        ), 404

    @app.get("/")
    def home():
        if "user_id" in session:
            return redirect(url_for("dashboard"))
        return render_template("home.html")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if "user_id" in session:
            return redirect(url_for("dashboard"))
        if request.method == "GET":
            return render_template("register.html")

        username = read_username()
        password = request.form.get("password", "")
        error = registration_error(username, password, request.form.get("confirm", ""))
        if error is None:
            user_id = accounts.create_user(username, password)
            if user_id is not None:
                log(user_id, "registered")
                start_pending_session(user_id, username)
                return redirect(url_for("setup"))
            error = "That username is taken. Choose another one."
        return render_template("register.html", error=error, username=username), 400

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if "user_id" in session:
            return redirect(url_for("dashboard"))
        if request.method == "GET":
            return render_template("login.html")

        username = read_username()
        account_id = accounts.get_user_id(username)
        # Checked before the password, so a locked account gives no hint about it.
        if account_id is not None and protection.is_locked(account_id):
            return locked_page()

        user_id = accounts.check_password(username, request.form.get("password", ""))
        if user_id is None:
            if account_id is None:
                log(None, "password_failed")
            elif record_failure(account_id, "password"):
                return locked_page()
            error = "Wrong username or password."
            return render_template("login.html", error=error, username=username), 401

        start_pending_session(user_id, username)
        if totp_service.is_totp_enabled(user_id):
            return redirect(url_for("enter_code"))
        return redirect(url_for("setup"))

    @app.route("/setup", methods=["GET", "POST"])
    @pending_required
    def setup():
        user_id = session["pending_user_id"]
        # Without this check, a stolen password would be enough to link a new phone.
        if totp_service.is_totp_enabled(user_id):
            return redirect(url_for("enter_code"))

        error = None
        if request.method == "POST":
            if totp_service.verify_totp(user_id, read_code()):
                codes = protection.create_backup_codes(user_id)
                log(user_id, "two_factor_enabled")
                complete_login("totp", first_login=True)
                # Rendered here, not on its own page, so the codes appear only once.
                return render_template("backup_codes.html", codes=codes)
            # Not counted as a failed login: the key is on this very page,
            # so there is nothing to guess yet.
            error = "That code is not right. Wait for a new one and try again."

        uri = totp_service.create_secret(user_id)
        page = render_template(
            "setup.html",
            error=error,
            qr=qr_data_uri(uri),
            secret=pyotp.parse_uri(uri).secret,
        )
        return page, 401 if error else 200

    @app.route("/login/code", methods=["GET", "POST"])
    @pending_required
    def enter_code():
        user_id = session["pending_user_id"]
        if not totp_service.is_totp_enabled(user_id):
            return redirect(url_for("setup"))
        if request.method == "GET":
            return render_template("code.html")

        if totp_service.verify_totp(user_id, read_code()):
            complete_login("totp")
            return redirect(url_for("dashboard"))
        if record_failure(user_id, "totp"):
            return locked_page()
        error = "That code is not right, or it was already used. Wait for a new one and try again."
        return render_template("code.html", error=error), 401

    @app.route("/login/backup-code", methods=["GET", "POST"])
    @pending_required
    def enter_backup_code():
        user_id = session["pending_user_id"]
        if not totp_service.is_totp_enabled(user_id):
            return redirect(url_for("setup"))
        if request.method == "GET":
            return render_template("backup_code.html")

        if protection.use_backup_code(user_id, read_code()):
            complete_login("backup_code")
            flash("You used a backup code. It will not work again.")
            return redirect(url_for("dashboard"))
        if record_failure(user_id, "backup_code"):
            return locked_page()
        error = "That backup code is not right, or it was already used."
        return render_template("backup_code.html", error=error), 401

    @app.get("/dashboard")
    @full_login_required
    def dashboard():
        return render_template("dashboard.html")

    @app.post("/logout")
    def logout():
        if "user_id" in session:
            log(session["user_id"], "logout")
        session.clear()
        flash("You are logged out.")
        return redirect(url_for("login"))

    return app


# Hosts such as Vercel import this file and look for a Flask app named `app`.
app = create_app()


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
