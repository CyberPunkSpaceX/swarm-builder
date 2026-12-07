"""SQLite storage. Lives on a local volume (never Gluster: SQLite + network FS = sadness)."""
import json
import sqlite3

from flask import current_app, g

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    must_change_pw INTEGER NOT NULL DEFAULT 0   -- 1 = still on the factory admin/admin
);
CREATE TABLE IF NOT EXISTS clients (
    id INTEGER PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    notes TEXT DEFAULT '',
    ssh_user TEXT DEFAULT 'root',
    ssh_port INTEGER DEFAULT 22,
    ssh_secret_enc TEXT DEFAULT '',     -- Fernet-encrypted private key or password
    ssh_auth TEXT DEFAULT 'key',        -- 'key' or 'password'
    use_sudo INTEGER DEFAULT 0,
    config_json TEXT DEFAULT '{}',      -- swarm/gluster/keepalived options
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY,
    client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    ip TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'manager',   -- manager | worker
    gluster INTEGER NOT NULL DEFAULT 1,     -- holds a brick?
    host_key TEXT DEFAULT '',               -- pinned on first connect (TOFU)
    position INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS builds (
    id INTEGER PRIMARY KEY,
    client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    started_at TEXT DEFAULT CURRENT_TIMESTAMP,
    finished_at TEXT,
    status TEXT DEFAULT 'running',          -- running | ok | failed
    kind TEXT NOT NULL DEFAULT 'build',     -- build | repair | upgrade
    log TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS update_checks (
    client_id INTEGER PRIMARY KEY REFERENCES clients(id) ON DELETE CASCADE,
    checked_at TEXT,                        -- UTC
    data_json TEXT DEFAULT '{}'             -- latest update check, see app/updates.py
);
"""


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"], timeout=30)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def connect(path):
    """Standalone connection for background threads (no app context)."""
    conn = sqlite3.connect(path, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(path):
    conn = connect(path)
    conn.executescript(SCHEMA)
    # Upgrade older databases in place. Existing users keep their password and are never forced
    # to change it (DEFAULT 0), so a running install is not kicked back to admin/admin.
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(users)")}
    if "must_change_pw" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN must_change_pw INTEGER NOT NULL DEFAULT 0")
    bcols = {r["name"] for r in conn.execute("PRAGMA table_info(builds)")}
    if "kind" not in bcols:
        conn.execute("ALTER TABLE builds ADD COLUMN kind TEXT NOT NULL DEFAULT 'build'")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.commit()
    conn.close()


def client_config(row):
    from .builder import default_config

    cfg = default_config()
    try:
        cfg.update(json.loads(row["config_json"] or "{}"))
    except ValueError:
        pass
    return cfg
