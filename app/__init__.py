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
        UPDATE_CHECK_HOURS=float(os.environ.get("UPDATE_CHECK_HOURS", "6")),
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
    app.cli.add_command(import_swarm)

    if app.config["START_POLLER"]:
        from . import monitor
        monitor.start_poller(app.config["DATABASE"], app.config["POLL_INTERVAL"])
        from . import updates
        updates.start_checker(app.config["DATABASE"], app.config["UPDATE_CHECK_HOURS"])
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


@click.command("import-swarm")
@click.option("--name", required=True, help="Client name to create.")
@click.option("--manager", required=True, help="IP of any manager node.")
@click.option("--user", default="root", show_default=True)
@click.option("--port", default=22, show_default=True)
@click.option("--key-file", type=click.File("r"), required=True,
              help="Private key file, or - to read it from stdin (keeps it off disk).")
@click.option("--sudo", is_flag=True, help="Run every command with sudo -n.")
@click.option("--notes", default="")
@with_appcontext
def import_swarm(name, manager, user, port, key_file, sudo, notes):
    """Read-only import of an existing swarm as a client (same as the web flow, all hosts)."""
    import json

    from . import importer

    key = key_file.read().strip() + "\n"
    conn = db.connect(current_app.config["DATABASE"])
    try:
        if conn.execute("SELECT 1 FROM clients WHERE name=?", (name,)).fetchone():
            raise click.ClickException(f"Client {name!r} already exists.")
        try:
            data = importer.discover(manager, port, user, "key", key, sudo)
        except importer.DiscoveryError as e:
            raise click.ClickException(str(e)) from e
        cur = conn.execute(
            "INSERT INTO clients (name, notes, ssh_user, ssh_port, ssh_auth, ssh_secret_enc, use_sudo, "
            "config_json) VALUES (?,?,?,?,?,?,?,?)",
            (name, notes, user, port, "key", crypto.encrypt(key), 1 if sudo else 0,
             json.dumps(data["config"])))
        for pos, h in enumerate(data["hosts"], 1):
            hk = data["manager_host_key"] if h["ip"] == manager else ""
            conn.execute("INSERT INTO hosts (client_id, name, ip, role, gluster, host_key, position) "
                         "VALUES (?,?,?,?,?,?,?)",
                         (cur.lastrowid, h["name"], h["ip"], h["role"], 1 if h["gluster"] else 0, hk, pos))
        conn.commit()
    finally:
        conn.close()
    cfg = data["config"]
    click.echo(f"Imported {name} (client #{cur.lastrowid}): " + ", ".join(
        f"{h['name']} {h['ip']} {h['role']}{' brick' if h['gluster'] else ''}" for h in data["hosts"]))
    click.echo("VIPs: " + (", ".join(v["vip"] for v in cfg["keepalived"].get("vips", [])) or "none"))
    click.echo("Gluster: " + (", ".join(cfg["gluster"].get("monitor_volumes", [])) or "none")
               + " mounts " + ", ".join(cfg["gluster"].get("mounts", [])))
    for w in data["warnings"] + data.get("notes", []):
        click.echo("warning: " + w)
