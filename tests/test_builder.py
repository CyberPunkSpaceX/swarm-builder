import pytest

from app import builder as b


def hosts(n_mgr=3, n_wrk=0, bricks=None):
    out = []
    for i in range(n_mgr + n_wrk):
        out.append({"id": i + 1, "name": f"node{i + 1}", "ip": f"10.0.0.{i + 10}",
                    "role": "manager" if i < n_mgr else "worker",
                    "gluster": 1 if (bricks is None and i < 3) or (bricks and i < bricks) else 0})
    return out


def test_default_plan_three_managers():
    steps = b.build_plan(hosts(), b.default_config())
    titles = [s.title for s in steps]
    assert titles.count("Join swarm as manager") == 2
    create = next(s for s in steps if s.title.startswith("Create volume"))
    assert "replica 3" in create.cmd and create.cmd.endswith("force")
    assert "10.0.0.10:/data/glusterfs/gv0/brick" in create.cmd


def test_join_tokens_are_placeholders_and_redacted():
    steps = b.build_plan(hosts(3, 1), b.default_config())
    join = next(s for s in steps if s.title == "Join swarm as worker")
    assert "{worker_token}" in join.cmd
    assert "SWMTKN" not in b.render(join.cmd, {"worker_token": "SWMTKN-1-x"}, secret_vars=join.secret_vars)
    assert "SWMTKN-1-x" in b.render(join.cmd, {"worker_token": "SWMTKN-1-x"}, mask=False)


def test_validation_catches_bad_layouts():
    cfg = b.default_config()
    assert any("even" in e for e in b.validate(hosts(2), cfg))
    assert any("no managers" in e for e in b.validate(hosts(0, 3), cfg))
    cfg["gluster"]["replica"] = 2
    assert any("multiple of replica" in e for e in b.validate(hosts(3), cfg))


def test_arbiter_and_disperse_layouts():
    cfg = b.default_config()
    cfg["gluster"]["arbiter"] = True
    create = next(s for s in b.build_plan(hosts(), cfg) if s.title.startswith("Create volume"))
    assert "replica 3 arbiter 1" in create.cmd
    cfg = b.default_config()
    cfg["gluster"].update(type="disperse", redundancy=1)
    create = next(s for s in b.build_plan(hosts(), cfg) if s.title.startswith("Create volume"))
    assert "disperse 3 redundancy 1" in create.cmd


def test_keepalived_config_unicast_and_tracking():
    cfg = b.default_config()
    cfg["keepalived"].update(enabled=True, vip="10.0.0.5", interface="ens18", track_container="npm_app")
    ka = [s for s in b.build_plan(hosts(), cfg) if "keepalived" in s.title]
    assert len(ka) == 3
    assert "priority 150" in ka[0].cmd and "priority 140" in ka[1].cmd
    assert "unicast_peer" in ka[0].cmd and "10.0.0.11" in ka[0].cmd
    assert "name=npm_app" in ka[0].cmd


def test_macvlan_ranges_are_split_per_host():
    cfg = b.default_config()
    cfg["macvlans"] = [{"name": "lan30", "parent": "eth0.30", "subnet": "10.40.30.0/24",
                        "gateway": "10.40.30.1", "ip_range": "10.40.30.128/25"}]
    steps = [s for s in b.build_plan(hosts(3), cfg) if s.title.startswith("Macvlan")]
    ranges = [s.cmd.split("--ip-range ")[1].split()[0] for s in steps if "--config-only" in s.cmd]
    assert ranges == ["10.40.30.128/27", "10.40.30.160/27", "10.40.30.192/27"]
    assert "--scope swarm" in steps[-1].cmd


def test_macvlan_bad_gateway():
    cfg = b.default_config()
    cfg["macvlans"] = [{"name": "x", "parent": "eth0", "subnet": "10.1.0.0/24",
                        "gateway": "10.2.0.1", "ip_range": ""}]
    assert any("gateway" in e for e in b.validate(hosts(), cfg))


def test_vrf_unit_and_guards():
    cfg = b.default_config()
    cfg["vrfs"] = [{"name": "vrf-st", "table": "100", "interfaces": ["eth1"]}]
    vrf = [s for s in b.build_plan(hosts(), cfg) if s.title.startswith("VRF")]
    assert len(vrf) == 3 and "type vrf table 100" in vrf[0].cmd and "master vrf-st" in vrf[0].cmd
    cfg["vrfs"][0]["table"] = "254"
    assert any("253-255" in e for e in b.validate(hosts(), cfg))
    cfg["vrfs"][0]["table"] = "100"
    cfg["keepalived"].update(enabled=True, vip="10.0.0.5", interface="eth1")
    assert any("VRRP" in e for e in b.validate(hosts(), cfg))


def test_addons_deploy_on_leader():
    cfg = b.default_config()
    cfg["addons"] = {"npm": True, "portainer": True, "dozzle": False, "uptime_kuma": True}
    steps = b.build_plan(hosts(), cfg)
    deploys = [s for s in steps if s.title.startswith("Deploy")]
    assert [s.host["name"] for s in deploys] == ["node1"] * 3
    assert any("docker secret create npm_db_password" in s.cmd for s in steps)
    assert "__LEADER__" in deploys[-1].cmd and "sed -i" in deploys[-1].cmd


def test_ha_report_grades():
    cfg = b.default_config()
    levels = dict((t.split(":")[0], lvl) for lvl, t in b.ha_report(hosts(1, bricks=1), cfg))
    assert levels["1 manager"] == "bad"
    cfg["gluster"]["type"] = "distributed"
    assert any(lvl == "bad" and "Distributed" in t for lvl, t in b.ha_report(hosts(), cfg))


def test_plan_error_raises():
    with pytest.raises(b.PlanError):
        b.build_plan([], b.default_config())
