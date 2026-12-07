import pytest

from app import create_app


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ADMIN_PASSWORD", "correct horse battery")
    monkeypatch.delenv("MASTER_KEY_FILE", raising=False)
    return create_app({"TESTING": True, "WTF_CSRF_ENABLED": False, "START_POLLER": False})


@pytest.fixture
def client(app):
    c = app.test_client()
    return c


def login(c, pw="correct horse battery"):
    return c.post("/login", data={"username": "admin", "password": pw})


def test_requires_login(client):
    r = client.get("/clients")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_bad_then_good_login(client):
    assert b"Nope" in login(client, "wrong").data
    r = login(client)
    assert r.status_code == 302 and r.headers["Location"].endswith("/clients")


def test_open_redirect_blocked(client):
    r = client.post("/login?next=//evil.example", data={"username": "admin", "password": "correct horse battery"})
    assert r.headers["Location"].endswith("/clients")


def test_client_flow(client):
    login(client)
    r = client.post("/clients", data={"name": "Acme", "notes": "test"})
    assert r.status_code == 302
    cid = int(r.headers["Location"].split("/")[2])
    for i, ip in enumerate(["10.0.0.10", "10.0.0.11", "10.0.0.12"]):
        client.post(f"/clients/{cid}/hosts", data={"name": f"n{i}", "ip": ip, "role": "manager", "gluster": "on"})
    client.post(f"/clients/{cid}/settings", data={"name": "Acme", "ssh_user": "root", "ssh_port": "22",
                                                  "ssh_auth": "password", "ssh_secret": "hunter2"})
    r = client.post(f"/clients/{cid}/build", data={
        "install_docker": "on", "networks": "proxy\nbackend, 10.30.0.0/24, encrypted",
        "macvlans": "lan30, eth0.30, 10.40.30.0/24, 10.40.30.1, 10.40.30.128/25",
        "vrfs": "", "g_enabled": "on", "g_install": "on", "g_volume": "gv0", "g_type": "replica",
        "g_replica": "3", "g_redundancy": "1", "g_brick_root": "/data/glusterfs",
        "g_mount_point": "/mnt/gluster", "g_force": "on", "k_enabled": "on", "k_vip": "10.0.0.5",
        "k_interface": "eth0", "k_router_id": "51", "k_track": "npm_app", "a_npm": "on",
        "sh_enabled": "on", "sh_interval": "60", "sh_force": "on"})
    assert r.status_code == 302
    page = client.get(f"/clients/{cid}/build").data.decode()
    assert "Dry run" in page and "Join swarm as manager" in page and "Deploy Nginx Proxy Manager" in page
    assert "hunter2" not in page
    assert client.get(f"/clients/{cid}").status_code == 200
    st = client.get(f"/api/clients/{cid}/status").get_json()
    assert st["summary"]["overall"] == "unknown" and len(st["hosts"]) == 3
    # the run button refuses without the typed confirmation
    r = client.post(f"/clients/{cid}/build/run", data={"confirm": "nope"})
    assert r.status_code == 302 and "/build" in r.headers["Location"]
    assert "Install self-heal watchdog" in page and "systemd mount unit" in page
    # repair page: dry run visible, run refuses without confirmation
    page = client.get(f"/clients/{cid}/repair").data.decode()
    assert "Run self-heal now" in page and "Run repair for real" in page
    r = client.post(f"/clients/{cid}/repair/run", data={"confirm": "nope"})
    assert r.status_code == 302 and r.headers["Location"].endswith("/repair")
    # turning self-heal off sticks
    client.post(f"/clients/{cid}/build", data={"g_enabled": "on", "g_volume": "gv0", "g_type": "replica",
                                               "g_replica": "3", "g_brick_root": "/data/glusterfs",
                                               "g_mount_point": "/mnt/gluster", "sh_interval": "60"})
    assert "Install self-heal watchdog" not in client.get(f"/clients/{cid}/build").data.decode()


def test_old_builds_table_gets_kind_column(tmp_path):
    import sqlite3
    from app import db
    path = str(tmp_path / "old.db")
    conn = sqlite3.connect(path)
    conn.executescript("CREATE TABLE builds (id INTEGER PRIMARY KEY, client_id INTEGER, status TEXT, log TEXT);"
                       "INSERT INTO builds (client_id, status) VALUES (1, 'ok');")
    conn.commit(); conn.close()
    db.init_db(path)
    row = sqlite3.connect(path).execute("SELECT kind FROM builds").fetchone()
    assert row[0] == "build"


def test_secret_is_encrypted_at_rest(app, client):
    login(client)
    client.post("/clients", data={"name": "Enc"})
    client.post("/clients/1/settings", data={"name": "Enc", "ssh_auth": "password", "ssh_secret": "hunter2"})
    import sqlite3
    row = sqlite3.connect(app.config["DATABASE"]).execute("SELECT ssh_secret_enc FROM clients").fetchone()
    assert row[0] and "hunter2" not in row[0]
