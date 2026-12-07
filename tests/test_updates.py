import json
import os
import re
import stat
import subprocess

import pytest

from app import builder as b
from app import updates as u
from tests.test_builder import hosts

APT_OUT = """OS Ubuntu 24.04.1 LTS
KERNEL 6.8.0-45-generic
NEWESTKERNEL 6.8.0-50-generic
UPTIME 123456
PKGMGR apt
LISTS 1765000000
APT Inst libssl3t64 [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
APT Inst docker-ce [5:27.3.1-1~ubuntu.24.04~noble] (5:27.4.0-1~ubuntu.24.04~noble Docker CE:noble [amd64]) []
APT Inst glusterfs-server [11.1-4ubuntu0.1] (11.1-4ubuntu0.2 Ubuntu:24.04/noble-updates [amd64])
APT Inst linux-image-6.8.0-51-generic (6.8.0-51.52 Ubuntu:24.04/noble-updates [amd64])
APT Inst tzdata [2024a-3ubuntu1.1] (2024b-0ubuntu0.24.04 Ubuntu:24.04/noble-updates [all])
HELD keepalived
PKG docker-ce 5:27.3.1-1~ubuntu.24.04~noble
PKG glusterfs-server 11.1-4ubuntu0.1
DOCKER 27.3.1
GLUSTER 11.1
"""


def test_parse_apt_check():
    r = u.parse_check(APT_OUT)
    assert r["os"].startswith("Ubuntu 24.04") and r["kernel"] == "6.8.0-45-generic"
    assert len(r["updates"]) == 5
    sec = [x["name"] for x in r["updates"] if x["security"]]
    assert sec == ["libssl3t64"]
    new = next(x for x in r["updates"] if x["name"].startswith("linux-image"))
    assert new["from"] == "" and new["to"] == "6.8.0-51.52"
    assert r["held"] == ["keepalived"] and r["docker"] == "27.3.1" and r["gluster"] == "11.1"
    assert u.reboot_needed(r)          # newer kernel installed than running


def test_advice_levels_and_words():
    r = u.parse_check(APT_OUT)
    a = u.advise_host(r)
    assert a["level"] == "urgent"
    text = " ".join(a["messages"])
    assert "1 security update" in text and "Docker 27.3.1 → 27.4.0" in text
    assert "GlusterFS 11.1-4ubuntu0.1 → 11.1-4ubuntu0.2" in text and "Major version jump" not in text
    assert "kernel 6.8.0-50-generic installed" in text and "keepalived" in text
    clean = u.parse_check("OS Debian 12\nKERNEL 6.1.0-28-amd64\nNEWESTKERNEL 6.1.0-28-amd64\nPKGMGR apt\n")
    assert u.advise_host(clean) == {"level": "ok", "messages": ["Up to date. Nothing to see here, move along."]}
    assert u.advise_host({"error": "TimeoutError: boom"})["level"] == "unknown"
    major = u.parse_check("APT Inst glusterfs-server [10.5-1] (11.1-1 Debian:12/stable [amd64])\n")
    assert "Major version jump" in " ".join(u.advise_host(major)["messages"])


def test_needrestart_parse():
    nr = u.parse_needrestart("NEEDRESTART-VER: 3.6\nNEEDRESTART-KSTA: 3\nNEEDRESTART-SVC: ssh.service\n")
    assert nr == {"services": ["ssh.service"], "kernel_status": 3}
    assert u.reboot_needed({"needrestart": nr})


SWARM_OUT = """### nodes
n1|node1|10.0.0.10|manager|{}|{"Leader":true,"Reachability":"reachable","Addr":"10.0.0.10:2377"}
n2|node2|0.0.0.0|manager|{"lse":"active"}|{"Reachability":"reachable","Addr":"10.0.0.11:2377"}
n3|node3|10.0.0.12|manager|{}|{"Reachability":"reachable","Addr":"10.0.0.12:2377"}
### services
web|{"Replicated":{"Replicas":2}}|{}
vault|{"Replicated":{"Replicas":1}}|{"Constraints":["node.role==manager"]}
lse|{"Replicated":{"Replicas":1}}|{"Constraints":["node.labels.lse == active"]}
agent|{"Global":{}}|{}
backup|{"ReplicatedJob":{}}|null
### tasks
node1|web.1|Running 2 hours ago
node2|web.2|Running 2 hours ago
node1|vault.1|Running 3 days ago
node2|lse.1|Running 1 day ago
node1|agent.n1|Running 2 hours ago
"""


def test_swarm_impact_dark_and_blip():
    imp = u.swarm_impact(SWARM_OUT, hosts())
    assert imp[1]["blip"] == ["vault"] and imp[1]["dark"] == []
    assert imp[2]["dark"] == ["lse"]        # only node2 has the label; matched by manager addr
    assert imp[3] == {"node": "node3", "dark": [], "blip": [], "squeezed": []}
    notes, _ = u.advise_cluster({"hosts": {}, "impact": imp}, hosts(), b.default_config(), None)
    text = " ".join(t for _, t in notes)
    assert "lse can only run on node2" in text and "vault" in text


# ---- plan

def _vip_cfg():
    cfg = b.default_config()
    cfg["keepalived"].update(enabled=True, vip="10.0.0.5")
    return cfg


def test_plan_order_vip_holder_last_and_steps():
    status = {"vips": {"10.0.0.5": "node1"}}
    steps = b.plan_for("upgrade", hosts(3, 1), _vip_cfg(), status)
    firsts = [s.host["name"] for s in steps if s.title.endswith("which Swarm node is this")]
    assert firsts == ["node2", "node3", "node4", "node1"]
    one = [s.title.split(": ", 1)[1] for s in steps if s.title.startswith("node1:")]
    assert one == ["which Swarm node is this", "refresh package lists, see what it needs",
                   "Swarm preflight (quorum, every other node Ready)",
                   "Gluster preflight (bricks, heals, split-brain)", "set maintenance marker",
                   "drain, wait for its services to run elsewhere", "hand its VIPs to another node",
                   "install updates (needrestart list-only)", "reboot if needed",
                   "docker, glusterd and mounts back", "wait for the node to be Ready",
                   "wait for bricks online and heals done", "back in service (active)",
                   "keepalived + self-heal back, clear marker"]
    # control commands for node1 run on another manager, never on the host being drained
    for s in steps:
        if s.title.startswith("node1:") and ("drain" in s.title or "Ready" in s.title or "active" in s.title):
            assert s.host["name"] != "node1"
    reboot = next(s for s in steps if s.title == "node1: reboot if needed")
    assert reboot.reboot_wait
    assert steps[-1].title == "Gluster op-version check"


def test_only_selected_hosts_and_reboot_policy():
    cfg = b.default_config()
    cfg["updates"] = {"only_hosts": [2], "reboot": "always"}
    steps = b.plan_for("upgrade", hosts(), cfg)
    assert {s.title.split(":")[0] for s in steps if ":" in s.title} == {"node2"}
    assert "always" in next(s for s in steps if s.title == "node2: reboot if needed").cmd


def test_plan_refuses_unsafe_clusters_and_respects_lock():
    with pytest.raises(b.PlanError, match="Raft quorum"):
        b.plan_for("upgrade", hosts(1, 2), b.default_config())
    cfg = b.default_config()
    cfg["gluster"]["replica"] = 2
    with pytest.raises(b.PlanError, match="replica 2"):
        b.plan_for("upgrade", hosts(), cfg)
    cfg = b.default_config()
    cfg["build_locked"] = True
    with pytest.raises(b.PlanError, match="upgrades are locked"):
        b.plan_for("upgrade", hosts(), cfg)
    cfg["updates"] = {"unlocked": True}
    assert b.plan_for("upgrade", hosts(), cfg)          # upgrades unlocked...
    with pytest.raises(b.PlanError):
        b.plan_for("build", hosts(), cfg)               # ...builds still locked
    with pytest.raises(b.PlanError):
        b.plan_for("repair", hosts(), cfg)


def _rendered(steps):
    vals = {}
    for s in steps:
        if s.capture:
            vals[s.capture] = "work:yes mark:no pkgs:3 reboot:yes" if s.capture.startswith("st_") else "abc123"
    known = b.captures(steps)
    return vals, known


def test_every_rendered_command_is_valid_bash_and_keeps_perl_braces():
    steps = b.plan_for("upgrade", hosts(3, 1), _vip_cfg(), None)
    vals, known = _rendered(steps)
    for s in steps:
        for cmd in (s.cmd, s.skip_if):
            if not cmd:
                continue
            out = b.render(cmd, vals, mask=False, known=known)
            assert not re.search(r"\{(st|node)_\d+\}", out), s.title
            r = subprocess.run(["bash", "-n"], input=out, text=True, capture_output=True)
            assert r.returncode == 0, f"{s.title}: {r.stderr}"
    up = next(s for s in steps if "install updates" in s.title)
    out = b.render(up.cmd, vals, mask=False, known=known)
    assert "$nrconf{override_rc}->{qr(^glusterd)} = 0;" in out
    assert "NEEDRESTART_MODE=l" in out and "--force-confold" in out
    back = next(s for s in steps if "mounts back" in s.title)
    assert "systemctl restart" in back.cmd and "\nmount " not in back.cmd and "&& mount " not in back.cmd


def test_render_leaves_unknown_braces_alone():
    assert b.render("$nrconf{override_rc} {st_1}", {}, known={"st_1"}) == "$nrconf{override_rc} <st_1>"
    assert b.render("{x}", {}) == "<x>"          # old callers unchanged


def test_gates_skip_hosts_with_nothing_to_do():
    steps = b.plan_for("upgrade", hosts(), b.default_config(), None)
    drain = next(s for s in steps if s.title == "node1: drain, wait for its services to run elsewhere")
    gl = next(s for s in steps if s.title == "node1: Gluster preflight (bricks, heals, split-brain)")

    def gate(skip, st):
        return subprocess.run(["bash", "-c", b.render(skip, {"st_1": st}, mask=False, known={"st_1"})]).returncode

    assert gate(drain.skip_if, "work:no mark:no pkgs:0 reboot:no") == 0           # skipped
    assert gate(drain.skip_if, "work:yes mark:no pkgs:4 reboot:no") == 1          # runs
    assert gate(gl.skip_if, "work:yes mark:yes pkgs:0 reboot:no") == 0            # resuming: skip preflight
    assert gate(gl.skip_if, "work:yes mark:no pkgs:4 reboot:no") == 1


# ---- the real shell against stubbed docker / gluster

def _stub_env(tmp_path, stubs):
    binp = tmp_path / "bin"
    binp.mkdir(exist_ok=True)
    for name, body in stubs.items():
        p = binp / name
        p.write_text("#!/bin/bash\n" + body + "\n")
        p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return dict(os.environ, PATH=f"{binp}:{os.environ['PATH']}", T=str(tmp_path))


def _docker_stub(nodes):
    lines = "\n".join(f"  {nid}) echo '{nid}|{rest}';;" for nid, rest in nodes)
    return ('case "$1 $2" in\n'
            f'  "node ls") echo "{" ".join(n for n, _ in nodes)}";;\n'
            '  "node inspect") case "$3" in\n' + lines + '\n  esac;;\nesac')


def _preflight(tmp_path, nodes, st="work:yes mark:no pkgs:3 reboot:no"):
    env = _stub_env(tmp_path, {"docker": _docker_stub(nodes)})
    cmd = b.render(u._fill(u.SWARM_PREFLIGHT, st="{st_1}", node="{node_1}"),
                   {"st_1": st, "node_1": "n1"}, mask=False, known={"st_1", "node_1"})
    return subprocess.run(["bash", "-c", cmd], env=env, text=True, capture_output=True)


R = '{"Reachability":"reachable"}'


def test_swarm_preflight_happy(tmp_path):
    r = _preflight(tmp_path, [("n1", f"node1|ready|active|{R}"), ("n2", f"node2|ready|active|{R}"),
                              ("n3", f"node3|ready|active|{R}"), ("n4", "node4|ready|active|null")])
    assert r.returncode == 0, r.stdout + r.stderr
    assert "3/3 managers reachable" in r.stdout


def test_swarm_preflight_refuses_quorum_loss_and_busy_nodes(tmp_path):
    r = _preflight(tmp_path, [("n1", f"node1|ready|active|{R}"),
                              ("n2", 'node2|down|active|{"Reachability":"unreachable"}'),
                              ("n3", f"node3|ready|drain|{R}")])
    assert r.returncode == 1
    assert "node node2 is down" in r.stdout and "manager node2 is unreachable" in r.stdout
    assert "node3 is drain" in r.stdout and "no quorum" in r.stdout


def test_swarm_preflight_resume_accepts_our_own_drain(tmp_path):
    nodes = [("n1", f"node1|ready|drain|{R}"), ("n2", f"node2|ready|active|{R}"), ("n3", f"node3|ready|active|{R}")]
    assert _preflight(tmp_path, nodes, "work:yes mark:yes pkgs:0 reboot:no").returncode == 0
    r = _preflight(tmp_path, nodes)                     # drained, but not by us
    assert r.returncode == 1 and "not by us" in r.stdout


VOLINFO = """Volume Name: gv0
Type: Replicate
Status: Started
Number of Bricks: 1 x 3 = 3
Brick1: 10.0.0.10:/data/glusterfs/gv0/brick
Brick2: 10.0.0.11:/data/glusterfs/gv0/brick
Brick3: 10.0.0.12:/data/glusterfs/gv0/brick
"""


def _volstatus_xml(online):
    # gluster pretty-prints its XML: one element per line
    nodes = "".join(f"<node>\n<hostname>10.0.0.{10 + i}</hostname>\n<path>/data/glusterfs/gv0/brick</path>\n"
                    f"<peerid>x</peerid>\n<status>{1 if on else 0}</status>\n</node>\n" for i, on in enumerate(online))
    nodes += "<node>\n<hostname>Self-heal Daemon</hostname>\n<path>localhost</path>\n<status>1</status>\n</node>\n"
    return ("<cliOutput>\n<opRet>0</opRet>\n<volStatus>\n<volumes>\n<volume>\n<volName>gv0</volName>\n"
            f"{nodes}</volume>\n</volumes>\n</volStatus>\n</cliOutput>\n")


def _gluster(tmp_path, online, heal=0, sb=0):
    (tmp_path / "volinfo").write_text(VOLINFO)
    (tmp_path / "volstatus").write_text(_volstatus_xml(online))
    stub = f'''case "$1 $2" in
  "peer status") echo "State: Peer in Cluster (Connected)";;
  "volume info") cat "$T/volinfo";;
  "volume status") cat "$T/volstatus";;
  "volume heal") if [ "$5" = split-brain ]; then echo "Number of entries in split-brain: {sb}"; else echo "Number of entries: {heal}"; echo "Number of entries: 0"; fi;;
esac'''
    env = _stub_env(tmp_path, {"gluster": stub, "timeout": 'shift; exec "$@"'})
    cmd = u._fill(u.GLUSTER_PREFLIGHT, vols="gv0")
    return subprocess.run(["bash", "-c", cmd], env=env, text=True, capture_output=True)


def test_gluster_preflight(tmp_path):
    r = _gluster(tmp_path, [True, True, True])
    assert r.returncode == 0 and "every brick online" in r.stdout, r.stdout + r.stderr
    r = _gluster(tmp_path, [True, False, True], heal=7)
    assert r.returncode == 1 and "2 of 3 bricks online" in r.stdout and "7 entries waiting" in r.stdout
    r = _gluster(tmp_path, [True, True, True], sb=2)
    assert r.returncode == 1 and "split-brain" in r.stdout


# ---- the engine: reboot, reconnect, carry on

class FakeSession:
    use_sudo, user = False, "root"

    def __init__(self, host, world):
        self.host, self.world = host, world
        self.new_host_key = None

    def run(self, cmd, timeout=600, sudo=None):
        w, name = self.world, self.host["name"]
        w["calls"].append((name, cmd))
        if cmd.startswith("case "):
            r = subprocess.run(["bash", "-c", cmd])
            return r.returncode, "", ""
        if cmd == "cat /proc/sys/kernel/random/boot_id":
            return 0, w["boot"][name] + "\n", ""
        if "Swarm.NodeID" in cmd and "LocalNodeState" not in cmd:
            return 0, f"id-{name}\n", ""
        if "work:$w" in cmd:
            return 0, ("work:yes mark:no pkgs:2 reboot:yes" if name == "node1" else
                       "work:no mark:no pkgs:0 reboot:no"), ""
        if "echo REBOOTING" in cmd:
            old = w["boot"][name]
            w["boot"][name] = old + "-new"
            return 0, f"BOOTID {old}\nrebooting: new-kernel\nREBOOTING\n", ""
        return 0, "ok\n", ""

    def close(self):
        pass


def test_engine_waits_for_reboot_and_continues(tmp_path, monkeypatch):
    from app import create_app, crypto
    from app import db as dbm
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.delenv("MASTER_KEY_FILE", raising=False)
    app = create_app({"TESTING": True, "START_POLLER": False})
    path = app.config["DATABASE"]
    conn = dbm.connect(path)
    cid = conn.execute("INSERT INTO clients (name, ssh_secret_enc, ssh_auth) VALUES ('Acme', ?, 'password')",
                       (crypto.encrypt("pw"),)).lastrowid
    for h in hosts():
        conn.execute("INSERT INTO hosts (client_id, name, ip, role, gluster, position) VALUES (?,?,?,?,?,?)",
                     (cid, h["name"], h["ip"], h["role"], h["gluster"], h["id"]))
    bid = conn.execute("INSERT INTO builds (client_id, kind) VALUES (?, 'upgrade')", (cid,)).lastrowid
    conn.commit()

    world = {"calls": [], "boot": {"node1": "b1", "node2": "b2", "node3": "b3"}, "opens": 0}

    def opener(client, host, secret, timeout=8):
        world["opens"] += 1
        return FakeSession(host, world)

    monkeypatch.setattr(b.ssh, "open_for", opener)
    monkeypatch.setattr(b, "_sleep", lambda s: None)
    monkeypatch.setattr(u, "start_check", lambda *a, **k: True)
    b._running.add(cid)
    b._run(path, cid, bid, kind="upgrade")
    row = conn.execute("SELECT status, log FROM builds WHERE id=?", (bid,)).fetchone()
    assert row["status"] == "ok", row["log"]
    log = row["log"]
    assert "waiting for node1 to reboot" in log and "node1 is back after" in log
    assert "node2: drain, wait for its services to run elsewhere ... nothing to do on this host" not in log
    assert "node2: drain, wait for its services to run elsewhere ... nothing to do, skipped" in log
    assert "Rolling upgrade done" in log
    # node1 got drained and activated by another manager, with its captured node id
    ran = [(h, c) for h, c in world["calls"] if "--availability" in c]
    assert [h for h, _ in ran] == ["node2", "node2"]
    assert all("id-node1" in c for _, c in ran)
    assert cid not in b._running


def test_updates_page_and_options(tmp_path, monkeypatch):
    from app import create_app
    from app import db as dbm
    from tests.test_app import login
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ADMIN_PASSWORD", "correct horse battery")
    monkeypatch.delenv("MASTER_KEY_FILE", raising=False)
    app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False, "START_POLLER": False})
    c = app.test_client()
    login(c)
    cid = int(c.post("/clients", data={"name": "Acme"}).headers["Location"].split("/")[2])
    for i in range(3):
        c.post(f"/clients/{cid}/hosts", data={"name": f"n{i}", "ip": f"10.0.0.{10 + i}", "role": "manager",
                                              "gluster": "on"})
    c.post(f"/clients/{cid}/settings", data={"name": "Acme", "ssh_user": "root", "ssh_port": "22",
                                             "ssh_auth": "password", "ssh_secret": "hunter2"})
    page = c.get(f"/clients/{cid}/updates").data.decode()
    assert "Never checked" in page and "Run rolling upgrade" in page and "Dry run" in page

    conn = dbm.connect(app.config["DATABASE"])
    h1 = conn.execute("SELECT id FROM hosts WHERE client_id=? ORDER BY id", (cid,)).fetchone()["id"]
    u.save(conn, cid, {"ts": 1765000000, "hosts": {h1: dict(u.parse_check(APT_OUT), security=1, reboot=True)},
                       "impact": {}})
    page = c.get(f"/clients/{cid}/updates").data.decode()
    assert "1 security" in page and "Docker 27.3.1 → 27.4.0" in page and "Recommendation:" in page
    lst = c.get("/clients").data.decode()
    assert "Updates: 1 security update" in lst

    r = c.post(f"/clients/{cid}/updates/options", data={"host": [str(h1)], "reboot": "always",
                                                         "converge_timeout": "5", "heal_timeout": "900"})
    assert r.status_code == 302
    cfg = json.loads(conn.execute("SELECT config_json FROM clients WHERE id=?", (cid,)).fetchone()[0])
    assert cfg["updates"]["only_hosts"] == [h1] and cfg["updates"]["converge_timeout"] == 60
    # saving the build form must not wipe the upgrade options
    c.post(f"/clients/{cid}/build", data={"g_enabled": "on", "g_volume": "gv0", "g_type": "replica",
                                          "g_replica": "3", "g_brick_root": "/data/glusterfs",
                                          "g_mount_point": "/mnt/gluster"})
    cfg = json.loads(conn.execute("SELECT config_json FROM clients WHERE id=?", (cid,)).fetchone()[0])
    assert cfg["updates"]["reboot"] == "always"

    # imported + locked: page explains, run refused, unlock only unlocks upgrades
    cfg["build_locked"] = True
    conn.execute("UPDATE clients SET config_json=? WHERE id=?", (json.dumps(cfg), cid))
    conn.commit()
    page = c.get(f"/clients/{cid}/updates").data.decode()
    assert "Upgrades are locked" in page
    r = c.post(f"/clients/{cid}/updates/run", data={"confirm": "Acme"})
    assert r.status_code == 302 and "#plan" in r.headers["Location"]
    assert conn.execute("SELECT COUNT(*) FROM builds WHERE kind='upgrade'").fetchone()[0] == 0
    c.post(f"/clients/{cid}/updates/unlock", data={"confirm": "Acme", "action": "unlock"})
    cfg = json.loads(conn.execute("SELECT config_json FROM clients WHERE id=?", (cid,)).fetchone()[0])
    assert cfg["updates"]["unlocked"] and cfg["build_locked"]
    assert "upgrades unlocked, builds and repairs still locked" in c.get(f"/clients/{cid}/updates").data.decode()


def test_drain_waits_and_reports_services_that_cannot_move(tmp_path):
    stub = r'''echo "docker $*" >> "$T/calls"
case "$1 $2" in
  "node update") exit 0;;
  "node ps") echo "Shutdown 2 seconds ago"; echo "Running 1 second ago" > /dev/null;;
  "service ls") echo "web replicated 2/2"; echo "lse replicated 0/1"; echo "backup replicated-job 0/1 (1/1 completed)"
                echo "vault replicated 1/1 (max 1 per node)";;
  "service ps") [ "$3" = lse ] && echo "no suitable node (scheduling constraints not satisfied on 3 nodes)";;
esac'''
    env = _stub_env(tmp_path, {"docker": stub})
    cmd = b.render(u._fill(u.DRAIN, node="{node_1}", converge=60), {"node_1": "abc"}, mask=False, known={"node_1"})
    r = subprocess.run(["bash", "-c", cmd], env=env, text=True, capture_output=True, timeout=30)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "down until it's back: lse" in r.stdout and "every other service is running" in r.stdout
    assert "docker node update --availability drain abc" in (tmp_path / "calls").read_text()


def test_drain_gives_up_when_a_service_never_settles(tmp_path):
    stub = r'''case "$1 $2" in
  "service ls") echo "web replicated 1/2";;
esac'''
    env = _stub_env(tmp_path, {"docker": stub, "sleep": "exit 0"})
    cmd = u._fill(u.DRAIN, node="abc", converge=0)
    cmd = cmd.replace("CONVERGE=0", "CONVERGE=-1")
    r = subprocess.run(["bash", "-c", cmd], env=env, text=True, capture_output=True, timeout=30)
    assert r.returncode == 1 and "still starting" in r.stdout and "stays drained" in r.stdout


def test_selfheal_needrestart_conf_survives_the_build_engine():
    """Regression: render() used to turn $nrconf{override_rc} into $nrconf<override_rc>, writing a
    broken needrestart config (Perl syntax error) on every node."""
    for kind in ("build", "repair"):
        steps = b.plan_for(kind, hosts(), b.default_config())
        known = b.captures(steps)
        inst = next(s for s in steps if "self-heal watchdog" in s.title and s.title.startswith("Install"))
        out = b.render(inst.cmd, {}, mask=False, known=known)
        assert "$nrconf{override_rc}->{qr(^glusterd)} = 0;" in out, kind
        assert "<override_rc>" not in b.plan_preview(steps)[steps.index(inst)]["cmd"]
