"""Fresh installs start at admin/admin and must set a real password before anything else."""
import sqlite3

import pytest

from app import create_app

NEW = "a much better password"


@pytest.fixture
def fresh(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.delenv("ADMIN_PASSWORD", raising=False)
    monkeypatch.delenv("ADMIN_PASSWORD_FILE", raising=False)
    monkeypatch.delenv("MASTER_KEY_FILE", raising=False)
    app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False, "START_POLLER": False})
    return app, app.test_client()


def _login(c, pw="admin"):
    return c.post("/login", data={"username": "admin", "password": pw})


def test_admin_admin_works_and_forces_change(fresh):
    _, c = fresh
    r = _login(c)
    assert r.status_code == 302 and r.headers["Location"].endswith("/welcome/password")


@pytest.mark.parametrize("path", ["/clients", "/account", "/", "/clients/1/build"])
def test_everything_else_is_locked(fresh, path):
    _, c = fresh
    _login(c)
    r = c.get(path)
    assert r.status_code == 302 and r.headers["Location"].endswith("/welcome/password")


def test_api_is_locked_too(fresh):
    _, c = fresh
    _login(c)
    assert c.get("/api/clients/1/status").status_code == 403
    assert c.post("/clients", data={"name": "sneaky"}).status_code == 302


def test_change_page_hides_nav(fresh):
    _, c = fresh
    _login(c)
    page = c.get("/welcome/password").data.decode()
    assert "Set your password" in page and ">Clients<" not in page


@pytest.mark.parametrize("new,confirm,msg", [
    ("short", "short", "12 characters"),
    (NEW, NEW + "x", "do not match"),
    ("admin", "admin", "12 characters"),
    ("Administrator", "Administrator", "botnet"),
])
def test_bad_new_passwords_rejected(fresh, new, confirm, msg):
    _, c = fresh
    _login(c)
    r = c.post("/welcome/password", data={"new": new, "confirm": confirm})
    assert msg in r.data.decode()
    assert c.get("/clients").status_code == 302


def test_full_first_login_flow(fresh):
    app, c = fresh
    _login(c)
    r = c.post("/welcome/password", data={"new": NEW, "confirm": NEW})
    assert r.status_code == 302 and r.headers["Location"].endswith("/clients")
    assert c.get("/clients").status_code == 200
    c.post("/logout")
    assert b"Nope" in _login(c).data            # admin/admin is gone
    r = _login(c, NEW)
    assert r.headers["Location"].endswith("/clients")
    assert c.get("/clients").status_code == 200  # no second forced change
    assert c.get("/welcome/password").headers["Location"].endswith("/account")


def test_restart_keeps_changed_password(fresh, tmp_path):
    app, c = fresh
    _login(c)
    c.post("/welcome/password", data={"new": NEW, "confirm": NEW})
    app2 = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False, "START_POLLER": False})
    c2 = app2.test_client()
    assert b"Nope" in _login(c2).data
    assert _login(c2, NEW).headers["Location"].endswith("/clients")


def test_supplied_password_skips_factory_default(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ADMIN_PASSWORD", "operator picked this one")
    monkeypatch.delenv("MASTER_KEY_FILE", raising=False)
    c = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False, "START_POLLER": False}).test_client()
    assert b"Nope" in _login(c).data
    r = _login(c, "operator picked this one")
    assert r.headers["Location"].endswith("/clients")


def test_existing_database_is_upgraded_not_reset(tmp_path, monkeypatch):
    """A live install made before this change keeps its password and is not forced to change it."""
    from werkzeug.security import generate_password_hash
    db = tmp_path / "swarm-builder.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, "
                 "password_hash TEXT NOT NULL)")
    conn.execute("INSERT INTO users (username, password_hash) VALUES ('admin', ?)",
                 (generate_password_hash("the old real password"),))
    conn.commit()
    conn.close()
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.delenv("ADMIN_PASSWORD", raising=False)
    monkeypatch.delenv("ADMIN_PASSWORD_FILE", raising=False)
    monkeypatch.delenv("MASTER_KEY_FILE", raising=False)
    c = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False, "START_POLLER": False}).test_client()
    assert b"Nope" in _login(c).data
    r = _login(c, "the old real password")
    assert r.headers["Location"].endswith("/clients")
    assert c.get("/clients").status_code == 200


def test_account_page_requires_confirm_match(fresh):
    _, c = fresh
    _login(c)
    c.post("/welcome/password", data={"new": NEW, "confirm": NEW})
    r = c.post("/account", data={"current": NEW, "new": "another long password", "confirm": "nope nope nope"})
    assert "do not match" in r.data.decode()


def test_reset_admin_cli(fresh):
    app, c = fresh
    _login(c)
    c.post("/welcome/password", data={"new": NEW, "confirm": NEW})
    c.post("/logout")
    res = app.test_cli_runner().invoke(args=["reset-admin"])
    assert "admin / admin" in res.output
    assert _login(c).headers["Location"].endswith("/welcome/password")
