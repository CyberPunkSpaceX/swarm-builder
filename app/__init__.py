import os
import secrets

import click
from flask import Flask, current_app
from flask.cli import with_appcontext
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash

from . import crypto, db

csrf = CSRFProtect()


def _read_secret(path):
    if path and os.path.exists(path):
        with open(path) as fh:
            return fh.read().strip()
    return None


def create_app(test_config=None):
    app = Flask(__name__)
    data_dir = os.environ.get("DATA_DIR", "/data")
    app.config.update(
        DATABASE=os.path.join(data_dir, "swarm-builder.db"),
        DATA_DIR=data_dir,
        POLL_INTERVAL=int(os.environ.get("POLL_INTERVAL", "30")),
        START_POLLER=os.environ.get("START_POLLER", "1") == "1",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    )
    if test_config:
        app.config.update(test_config)
    os.makedirs(app.config["DATA_DIR"], exist_ok=True)

    app.secret_key = (_read_secret(os.environ.get("SECRET_KEY_FILE"))
                      or app.config.get("SECRET_KEY") or _persistent_secret(app.config["DATA_DIR"]))
    crypto.init(os.environ.get("MASTER_KEY_FILE"), app.config["DATA_DIR"])
    db.init_db(app.config["DATABASE"])
    _ensure_admin(app)

    csrf.init_app(app)
    app.teardown_appcontext(db.close_db)

    from .views import bp
    app.register_blueprint(bp)
    app.cli.add_command(reset_admin)

    if app.config["START_POLLER"]:
        from . import monitor
        monitor.start_poller(app.config["DATABASE"], app.config["POLL_INTERVAL"])
    return app


def _persistent_secret(data_dir):
    path = os.path.join(data_dir, "flask-secret")
    if not os.path.exists(path):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(secrets.token_hex(32))
    with open(path) as fh:
        return fh.read().strip()


DEFAULT_ADMIN_USER = "admin"
DEFAULT_ADMIN_PASSWORD = "admin"


def _ensure_admin(app):
    """Create the first account on an empty database.

    No password supplied: the factory login is admin / admin and the app forces a password change
    before anything else works. A password supplied via ADMIN_PASSWORD_FILE / ADMIN_PASSWORD is used
    as-is (the operator already picked it). A database that already has users is never touched.
    """
    conn = db.connect(app.config["DATABASE"])
    try:
        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            return
        pw = (_read_secret(os.environ.get("ADMIN_PASSWORD_FILE"))
              or os.environ.get("ADMIN_PASSWORD"))
        must_change = 0
        if not pw:
            pw, must_change = DEFAULT_ADMIN_PASSWORD, 1
            app.logger.warning("Fresh install: log in as admin / admin and set a real password. "
                               "Do it before exposing this app anywhere.")
        user = os.environ.get("ADMIN_USER", DEFAULT_ADMIN_USER)
        conn.execute("INSERT INTO users (username, password_hash, must_change_pw) VALUES (?, ?, ?)",
                     (user, generate_password_hash(pw), must_change))
        conn.commit()
    finally:
        conn.close()


@click.command("reset-admin")
@with_appcontext
def reset_admin():
    """Forgot the password? Put the admin account back on admin/admin with a forced change."""
    conn = db.connect(current_app.config["DATABASE"])
    try:
        user = os.environ.get("ADMIN_USER", DEFAULT_ADMIN_USER)
        cur = conn.execute("UPDATE users SET password_hash=?, must_change_pw=1 WHERE username=?",
                           (generate_password_hash(DEFAULT_ADMIN_PASSWORD), user))
        if not cur.rowcount:
            conn.execute("INSERT INTO users (username, password_hash, must_change_pw) VALUES (?, ?, 1)",
                         (user, generate_password_hash(DEFAULT_ADMIN_PASSWORD)))
        conn.commit()
    finally:
        conn.close()
    click.echo(f"{user} is back on admin / admin. Log in and set a new password right away.")
