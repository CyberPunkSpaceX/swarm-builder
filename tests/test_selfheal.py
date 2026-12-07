import os
import stat
import subprocess

import pytest

from app import builder as b
from app import monitor, selfheal
from tests.test_builder import hosts


def test_mount_uses_systemd_unit_not_hand_mount():
    steps = b.build_plan(hosts(3, 1), b.default_config())
    mounts = [s for s in steps if s.title.startswith("Mount gv0")]
    assert len(mounts) == 4
    for s in mounts:
        assert "systemctl restart $(systemd-escape -p --suffix=mount /mnt/gluster)" in s.cmd
        assert "|| mount " not in s.cmd and "&& mount " not in s.cmd
        assert "nofail" in s.cmd and "x-systemd.requires" not in s.cmd
    brick, client = mounts[0], mounts[3]
    assert "x-systemd.after=glusterd.service" in brick.cmd
    assert "x-systemd.after=glusterd.service" not in client.cmd   # workers have no glusterd
    assert "localhost:/gv0" in brick.cmd and "10.0.0.10:/gv0" in client.cmd


def test_watchdog_installed_on_every_node_after_mounts():
    steps = b.build_plan(hosts(3, 1), b.default_config())
    titles = [s.title for s in steps]
    wd = [i for i, t in enumerate(titles) if t == "Install self-heal watchdog"]
    assert len(wd) == 4
    assert max(i for i, t in enumerate(titles) if t.startswith("Mount gv0")) < wd[0]
    s = steps[wd[0]]
    assert "swarm-selfheal.timer" in s.cmd and "50-swarm-builder.conf" in s.cmd
    assert "qr(^glusterd)" in s.cmd
    assert s.skip_if.startswith('[ "$(cat /var/lib/swarm-selfheal/version')
    # only the first brick host nudges heals
    assert "HEAL_KICK=1" in steps[wd[0]].cmd and "HEAL_KICK=0" in steps[wd[1]].cmd
    assert "BRICK_HOST=0" in steps[wd[3]].cmd


def test_self_heal_can_be_turned_off_and_validated():
    cfg = b.default_config()
    cfg["self_heal"]["enabled"] = False
    assert not any("self-heal" in s.title for s in b.build_plan(hosts(), cfg))
    assert any(level == "warn" and "Self-heal is off" in t for level, t in b.ha_report(hosts(), cfg))
    cfg["self_heal"].update(enabled=True, interval=5)
    assert any("interval" in e for e in b.validate(hosts(), cfg))


def test_repair_plan_brick_hosts_first_and_respects_lock():
    hs = hosts(3, 1)
    hs[0]["gluster"] = 0           # make a manager a pure client, so ordering matters
    hs[3]["gluster"] = 1
    steps = b.plan_for("repair", hs, b.default_config())
    runs = [s for s in steps if s.title == "Run self-heal now"]
    assert [s.host["name"] for s in runs] == ["node2", "node3", "node4", "node1"]
    assert steps[-1].title == "Swarm state after repair"
    cfg = b.default_config()
    cfg["build_locked"] = True
    with pytest.raises(b.PlanError):
        b.plan_for("repair", hs, cfg)


def test_script_is_valid_bash():
    for h in hosts(3, 1):
        script = selfheal.script_for(h, b.default_config(), True)
        r = subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True)
        assert r.returncode == 0, r.stderr


def test_monitor_reads_selfheal_state():
    r = monitor.parse_host("SELFHEAL active\nHEALLAST 2026-12-06T10:00:00Z node1 /mnt/gluster is back\n")
    assert r["selfheal"] == "active" and r["heal_last"].endswith("is back")
    assert "stat -t" in monitor.HOST_CMD and "swarm-selfheal.timer" in monitor.HOST_CMD


# ---- run the real watchdog script against stubbed system tools --------------------------------

STUBS = {
    "systemctl": r'''echo "systemctl $*" >> "$T/calls"
case "$1" in
  is-active) exit 0;;
  show) echo "Sun 2026-12-06 10:00:00 UTC";;
  restart) case "$2" in *.mount) [ -f "$T/mount_fails" ] || touch "$T/mounted";; esac;;
esac
exit 0''',
    "systemd-escape": 'echo mnt-gluster.mount',
    "mountpoint": '[ -f "$T/mounted" ]',
    "stat": '[ -f "$T/mounted" ]',
    "timeout": 'shift; exec "$@"',
    "logger": 'exit 0',
    "umount": 'echo "umount $*" >> "$T/calls"',
    "pgrep": 'exit 0',
    "gluster": r'''echo "gluster $*" >> "$T/calls"
case "$2" in info) echo "Status: Started";; heal) [ "$4" = info ] && echo "Number of entries: 0";; esac
exit 0''',
    "docker": r'''echo "docker $*" >> "$T/calls"
case "$1" in
  info) echo "${MANAGER:-true}";;
  ps) echo c1; echo c2;;
  inspect) case "$4" in
      c1) echo "${C1_START:-2026-12-06T09:00:00.123456789Z}|app_web|/app_web.1.abc|/mnt/gluster/app /etc/hosts ";;
      c2) echo "2026-12-06T11:00:00Z|app_db|/app_db.1.def|/mnt/gluster/db ";;
    esac;;
esac
exit 0''',
}


@pytest.fixture
def sandbox(tmp_path):
    binp = tmp_path / "bin"
    binp.mkdir()
    for name, body in STUBS.items():
        p = binp / name
        p.write_text("#!/bin/bash\n" + body + "\n")
        p.chmod(p.stat().st_mode | stat.S_IEXEC)
    fstab = tmp_path / "fstab"
    fstab.write_text("localhost:/gv0 /mnt/gluster glusterfs defaults,_netdev 0 0\n")

    def run(mounted=True, mount_fails=False, manager="true", c1_start=None):
        (tmp_path / "calls").write_text("")
        for f in ("mounted", "mount_fails"):
            if (tmp_path / f).exists():
                (tmp_path / f).unlink()
        if mounted:
            (tmp_path / "mounted").touch()
        if mount_fails:
            (tmp_path / "mount_fails").touch()
        script = tmp_path / "selfheal.sh"
        script.write_text(selfheal.script_for(hosts()[0], b.default_config(), True))
        env = dict(os.environ, PATH=f"{binp}:{os.environ['PATH']}", T=str(tmp_path),
                   SELFHEAL_STATE=str(tmp_path / "state"), SELFHEAL_LOCK=str(tmp_path / "lock"),
                   SELFHEAL_FSTAB=str(fstab), MANAGER=manager)
        if c1_start:
            env["C1_START"] = c1_start
        r = subprocess.run(["bash", str(script)], env=env, text=True, capture_output=True, timeout=60)
        assert r.returncode == 0, r.stderr
        return r.stdout, (tmp_path / "calls").read_text()
    return run


def test_healthy_cluster_is_left_alone(sandbox):
    out, calls = sandbox(mounted=True, c1_start="2026-12-06T10:30:00Z")
    assert "all healthy" in out
    assert "restart" not in calls and "service update" not in calls


def test_dead_mount_restarts_unit_and_replaces_stale_service(sandbox):
    out, calls = sandbox(mounted=False)
    assert "systemctl restart mnt-gluster.mount" in calls
    assert "/mnt/gluster is back" in out
    # c1 started before the mount came back -> forced; c2 started after -> untouched
    assert "docker service update --force --detach app_web" in calls
    assert "update --force --detach app_db" not in calls


def test_container_that_beat_the_mount_at_boot_is_replaced(sandbox):
    # mount healthy, but c1 started before the mount unit came up (boot race): it sees the
    # empty directory under the mount, so it gets replaced too
    out, calls = sandbox(mounted=True)
    assert "systemctl restart" not in calls
    assert "docker service update --force --detach app_web" in calls


def test_worker_stops_stale_task_instead(sandbox):
    out, calls = sandbox(mounted=False, manager="false")
    assert "docker stop c1" in calls and "service update" not in calls


def test_mount_that_stays_dead_does_not_touch_containers(sandbox, monkeypatch):
    import app.selfheal as sh
    monkeypatch.setattr(sh, "SCRIPT_BODY", sh.SCRIPT_BODY.replace("sleep 5", "sleep 0"))
    out, calls = sandbox(mounted=False, mount_fails=True)
    assert "still dead" in out
    assert "service update" not in calls and "docker stop" not in calls
