import os
import secrets

from flask import Flask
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


def _ensure_admin(app):
    conn = db.connect(app.config["DATABASE"])
    try:
        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            return
        pw = (_read_secret(os.environ.get("ADMIN_PASSWORD_FILE"))
              or os.environ.get("ADMIN_PASSWORD"))
        if not pw:
            pw = secrets.token_urlsafe(14)
            path = os.path.join(app.config["DATA_DIR"], "initial-admin-password")
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(pw + "\n")
            app.logger.warning("No ADMIN_PASSWORD_FILE given. Generated admin password saved to %s", path)
        user = os.environ.get("ADMIN_USER", "admin")
        conn.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)",
                     (user, generate_password_hash(pw)))
        conn.commit()
    finally:
        conn.close()
