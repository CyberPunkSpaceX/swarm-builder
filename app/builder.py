"""Turn a client's hosts + options into an ordered build plan, then run it over SSH.

Every step is idempotent-ish: `skip_if` is a check command; when it exits 0 the step
is skipped. That way re-running a half-finished build picks up where it died.
"""
import copy
import ipaddress
import math
import re
import secrets
import shlex
import threading
import time
from dataclasses import dataclass, field

from . import crypto, db, selfheal, ssh, updates

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
PATH_RE = re.compile(r"^/[A-Za-z0-9_./-]+$")
IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")
CIDR_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$")
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def default_config():
    return {
        "install_docker": True,
        "default_addr_pool": "",
        "networks": [{"name": "proxy", "subnet": "", "attachable": True, "encrypted": False}],
        "gluster": {
            "enabled": True,
            "install": True,
            "volume": "gv0",
            "type": "replica",       # replica | distributed | disperse
            "replica": 3,
            "arbiter": False,
            "redundancy": 1,
            "brick_root": "/data/glusterfs",
            "mount_point": "/mnt/gluster",
            "force": True,           # needed when bricks live on the root disk
        },
        "keepalived": {
            "enabled": False,
            "vip": "",
            "interface": "eth0",
            "router_id": 51,
            "auth_pass": "",
            "track_container": "",   # VIP follows this container (e.g. npm_app)
        },
        # macvlan: containers get real LAN IPs. ip_range is split per host so
        # nodes never hand out the same address.
        "macvlans": [],   # [{"name","parent","subnet","gateway","ip_range"}]
        # Linux VRFs, persisted with a systemd oneshot unit per VRF
        "vrfs": [],       # [{"name","table","interfaces":[...]}]
        # Per-node watchdog timer: restarts docker/glusterd, dead bricks and dead Gluster mounts
        # (via their systemd mount unit), and replaces containers stuck on a stale mount.
        "self_heal": {
            "enabled": True,
            "interval": 60,          # seconds between runs
            "force_update": True,    # managers: docker service update --force stale services
        },
        # Update checker + rolling upgrade (app/updates.py)
        "updates": {
            "reboot": "needed",          # needed | always
            "converge_timeout": 600,     # s for services to settle elsewhere after a drain
            "heal_timeout": 3600,        # s for Gluster heals after a host comes back
            "only_hosts": [],            # empty = every host
            "unlocked": False,           # imported clients: upgrades allowed, builds still locked
        },
        "addons": {
            "npm": False,
            "portainer": False,
            "dozzle": False,
            "uptime_kuma": False,
        },
    }


@dataclass
class Step:
    title: str
    host: dict            # {"id","name","ip"}
    cmd: str
    skip_if: str = ""
    capture: str = ""     # store stdout under this name for later {placeholders}
    timeout: int = 600
    secret_vars: list = field(default_factory=list)
    reboot_wait: bool = False   # step may reboot the host: when it prints REBOOTING, wait for it
    skip_msg: str = "already done, skipped"


class PlanError(ValueError):
    pass


LOCKED_MSG = ("Imported cluster: builds are locked so nothing here can change it by accident. "
              "Unlock under Hosts & SSH if you really want the builder to manage it.")


def validate(hosts, cfg):
    errors = []
    if cfg.get("build_locked"):
        errors.append(LOCKED_MSG)
    managers = [h for h in hosts if h["role"] == "manager"]
    if not hosts:
        errors.append("Add at least one host.")
    if hosts and not managers:
        errors.append("You need at least one manager. A swarm with no managers is just a crowd.")
    if len(managers) % 2 == 0 and managers:
        errors.append(f"{len(managers)} managers is an even number; Raft quorum prefers 1, 3 or 5.")
    for h in hosts:
        if not IP_RE.match(h["ip"]):
            errors.append(f"Host {h['name']}: '{h['ip']}' is not an IPv4 address.")
    for n in cfg.get("networks", []):
        if not NAME_RE.match(n.get("name", "")):
            errors.append(f"Network name '{n.get('name')}' is invalid.")
        if n.get("subnet") and not CIDR_RE.match(n["subnet"]):
            errors.append(f"Network {n['name']}: subnet '{n['subnet']}' is not CIDR.")
    if cfg.get("default_addr_pool") and not CIDR_RE.match(cfg["default_addr_pool"]):
        errors.append("Default address pool must be CIDR, e.g. 10.20.0.0/16.")

    g = cfg["gluster"]
    if g["enabled"]:
        bricks = [h for h in hosts if h["gluster"]]
        n = len(bricks)
        if not NAME_RE.match(g["volume"]):
            errors.append("Gluster volume name is invalid.")
        for key in ("brick_root", "mount_point"):
            if not PATH_RE.match(g[key]):
                errors.append(f"Gluster {key.replace('_', ' ')} must be an absolute path.")
        if n == 0:
            errors.append("Gluster is enabled but no host is marked as a brick host.")
        elif g["type"] == "replica":
            r = int(g["replica"])
            if r < 2:
                errors.append("Replica count must be at least 2 (1 is just a disk with extra steps).")
            elif n % r:
                errors.append(f"{n} bricks is not a multiple of replica {r}.")
            if g["arbiter"] and r != 3:
                errors.append("Arbiter needs replica 3 (2 data + 1 arbiter).")
        elif g["type"] == "disperse":
            red = int(g["redundancy"])
            if n < 3:
                errors.append("Disperse needs at least 3 bricks.")
            elif red < 1 or 2 * red >= n:
                errors.append(f"Redundancy {red} must be at least 1 and less than half of {n} bricks.")
        elif g["type"] != "distributed":
            errors.append("Unknown Gluster volume type.")

    k = cfg["keepalived"]
    if k["enabled"]:
        if not IP_RE.match(k["vip"]):
            errors.append("Keepalived VIP must be an IPv4 address.")
        if not IFACE_RE.match(k["interface"]):
            errors.append("Keepalived interface name looks wrong.")
        if not 1 <= int(k["router_id"]) <= 255:
            errors.append("Keepalived router id must be 1-255.")
        if k["track_container"] and not NAME_RE.match(k["track_container"]):
            errors.append("Track container name is invalid.")

    for m in cfg.get("macvlans", []):
        nm = m.get("name", "")
        if not NAME_RE.match(nm):
            errors.append(f"Macvlan name '{nm}' is invalid.")
        if not IFACE_RE.match(m.get("parent", "")):
            errors.append(f"Macvlan {nm}: parent interface is invalid (e.g. eth0 or eth0.30).")
        try:
            net = ipaddress.ip_network(m.get("subnet", ""), strict=True)
            if m.get("gateway") and ipaddress.ip_address(m["gateway"]) not in net:
                errors.append(f"Macvlan {nm}: gateway is outside the subnet.")
            rng = ipaddress.ip_network(m.get("ip_range") or m["subnet"], strict=True)
            if not rng.subnet_of(net):
                errors.append(f"Macvlan {nm}: IP range must sit inside the subnet.")
            elif hosts and _split_range(rng, len(hosts)) is None:
                errors.append(f"Macvlan {nm}: IP range is too small to split across {len(hosts)} hosts.")
        except ValueError:
            errors.append(f"Macvlan {nm}: subnet / gateway / range must be valid IPv4 (CIDR for ranges).")

    for v in cfg.get("vrfs", []):
        nm = v.get("name", "")
        if not NAME_RE.match(nm) or len(nm) > 15:
            errors.append(f"VRF name '{nm}' is invalid (max 15 chars).")
        try:
            t = int(v.get("table", 0))
            if not 1 <= t <= 4294967295 or t in (253, 254, 255):
                raise ValueError
        except (TypeError, ValueError):
            errors.append(f"VRF {nm}: table must be a number, not 253-255 (those belong to the kernel).")
        for i in v.get("interfaces", []):
            if not IFACE_RE.match(i):
                errors.append(f"VRF {nm}: interface '{i}' is invalid.")
            if k["enabled"] and i == k["interface"]:
                errors.append(f"VRF {nm}: {i} carries the VRRP VIP; moving it into a VRF breaks HA and probably SSH.")

    sh = cfg.get("self_heal", {})
    try:
        if not 30 <= int(sh.get("interval", 60)) <= 3600:
            raise ValueError
    except (TypeError, ValueError):
        errors.append("Self-heal interval must be 30-3600 seconds.")

    a = cfg.get("addons", {})
    if (a.get("npm") or a.get("portainer")) and not cfg["gluster"]["enabled"]:
        errors.append("NPM and Portainer keep data on the Gluster mount; enable Gluster or turn them off.")
    return errors


def _split_range(rng, n):
    """Split a CIDR into n equal per-host chunks (rounded up to a power of 2)."""
    bits = math.ceil(math.log2(n)) if n > 1 else 0
    if rng.prefixlen + bits > 30:
        return None
    return list(rng.subnets(prefixlen_diff=bits))[:n]


def ha_report(hosts, cfg):
    """Plain-language HA grades. Each item: (level, text) with level ok|warn|bad."""
    out = []
    managers = [h for h in hosts if h["role"] == "manager"]
    m = len(managers)
    if m == 0:
        pass
    elif m == 1:
        out.append(("bad", "1 manager: if it dies, the swarm can't schedule anything. Use 3."))
    elif m % 2 == 0:
        out.append(("warn", f"{m} managers tolerate the same failures as {m - 1}. Use an odd number."))
    elif m > 7:
        out.append(("warn", f"{m} managers: Raft gets chatty past 7. 3 or 5 is the sweet spot."))
    else:
        out.append(("ok", f"{m} managers: survives {(m - 1) // 2} manager failure(s)."))

    g = cfg["gluster"]
    if g["enabled"]:
        bricks = [h for h in hosts if h["gluster"]]
        if g["type"] == "distributed":
            out.append(("bad", "Distributed volume: no copies. Lose a node, lose its files. Cheap thrills only."))
        elif g["type"] == "replica" and int(g["replica"]) == 2 and not g["arbiter"]:
            out.append(("warn", "Replica 2 is split-brain bait. Use replica 3 or replica 3 arbiter 1."))
        elif g["type"] == "replica":
            out.append(("ok", f"Gluster replica {3 if g['arbiter'] else g['replica']}"
                              f"{' arbiter 1' if g['arbiter'] else ''}: survives one brick host failure."))
        elif g["type"] == "disperse":
            out.append(("ok", f"Disperse: survives {g['redundancy']} brick failure(s) of {len(bricks)}."))
        if bricks and len(bricks) < 3:
            out.append(("warn", f"Only {len(bricks)} Gluster host(s): server quorum needs 3 to stay writable safely."))
    else:
        out.append(("warn", "No shared storage: services with data can't move between nodes."))

    k = cfg["keepalived"]
    if not k["enabled"]:
        out.append(("warn", "No VRRP VIP: clients point at one node's IP, which is HA in name only."))
    elif m < 2:
        out.append(("bad", "VRRP with one manager is a VIP with nowhere to go."))
    elif not k["track_container"]:
        out.append(("warn", "VIP isn't tracking a service: it stays on a node even if the proxy there is dead."))
    else:
        out.append(("ok", f"VRRP VIP {k['vip']} follows {k['track_container']}."))
    if selfheal.enabled(cfg):
        out.append(("ok", "Self-heal watchdog on every node: dead glusterd, bricks and mounts get fixed, "
                          "and containers stuck on a stale mount get replaced."))
    elif g["enabled"]:
        out.append(("warn", "Self-heal is off: a dead Gluster mount stays dead until someone notices."))
    if cfg.get("addons", {}).get("uptime_kuma"):
        out.append(("warn", "Uptime Kuma uses SQLite on a local volume, so it's pinned to the leader (not HA)."))
    return out


def _h(row):
    return {"id": row["id"], "name": row["name"], "ip": row["ip"]}


def build_plan(hosts, cfg):
    errors = validate(hosts, cfg)
    if errors:
        raise PlanError(errors)
    q = shlex.quote
    steps = []
    managers = [h for h in hosts if h["role"] == "manager"]
    leader = managers[0]
    L = _h(leader)

    # 1. Preflight
    for h in hosts:
        steps.append(Step("Preflight: say hello", _h(h),
                          "hostname; uname -r; (docker --version || echo 'docker: not installed'); "
                          "(gluster --version 2>/dev/null | head -1 || echo 'gluster: not installed')",
                          timeout=30))

    # 1b. VRFs (before Docker, so docker.service starts after them on boot)
    steps += _vrf_steps(hosts, cfg)

    # 2. Docker
    if cfg["install_docker"]:
        for h in hosts:
            steps.append(Step("Install Docker Engine", _h(h),
                              "curl -fsSL https://get.docker.com | sh && systemctl enable --now docker",
                              skip_if="command -v docker >/dev/null"))

    swarm_active = "[ \"$(docker info --format '{{.Swarm.LocalNodeState}}')\" = active ]"

    # 3. Swarm init + join
    init = f"docker swarm init --advertise-addr {leader['ip']}"
    if cfg.get("default_addr_pool"):
        init += f" --default-addr-pool {cfg['default_addr_pool']}"
    steps.append(Step("Swarm init on leader", L, init, skip_if=swarm_active))
    steps.append(Step("Fetch manager join token", L, "docker swarm join-token -q manager",
                      capture="manager_token"))
    steps.append(Step("Fetch worker join token", L, "docker swarm join-token -q worker",
                      capture="worker_token"))
    for h in hosts:
        if h["id"] == leader["id"]:
            continue
        tok = "manager_token" if h["role"] == "manager" else "worker_token"
        steps.append(Step(f"Join swarm as {h['role']}", _h(h),
                          f"docker swarm join --token {{{tok}}} --advertise-addr {h['ip']} {leader['ip']}:2377",
                          skip_if=swarm_active, secret_vars=[tok]))

    # 4. Overlay networks
    for n in cfg.get("networks", []):
        cmd = "docker network create -d overlay"
        if n.get("attachable"):
            cmd += " --attachable"
        if n.get("encrypted"):
            cmd += " --opt encrypted"
        if n.get("subnet"):
            cmd += f" --subnet {n['subnet']}"
        cmd += f" {q(n['name'])}"
        steps.append(Step(f"Overlay network {n['name']}", L, cmd,
                          skip_if=f"docker network inspect {q(n['name'])} >/dev/null 2>&1"))

    # 4b. Macvlan networks
    steps += _macvlan_steps(hosts, cfg, L)

    # 5. GlusterFS
    g = cfg["gluster"]
    if g["enabled"]:
        bricks = [h for h in hosts if h["gluster"]]
        first = bricks[0]
        vol = g["volume"]
        brick_dir = f"{g['brick_root'].rstrip('/')}/{vol}/brick"
        if g["install"]:
            for h in bricks:
                steps.append(Step("Install glusterfs-server", _h(h),
                                  "apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q "
                                  "glusterfs-server && systemctl enable --now glusterd",
                                  skip_if="command -v gluster >/dev/null && systemctl is-active -q glusterd"))
        for h in bricks:
            steps.append(Step("Create brick directory", _h(h), f"mkdir -p {q(brick_dir)}"))
        for h in bricks[1:]:
            steps.append(Step(f"Peer probe {h['name']}", _h(first), f"gluster peer probe {h['ip']}",
                              skip_if=f"gluster pool list | grep -qw {h['ip']}"))
        if len(bricks) > 1:
            need = len(bricks) - 1
            steps.append(Step("Wait for peers to connect", _h(first),
                              f"for i in $(seq 30); do [ \"$(gluster peer status | grep -c 'Peer in Cluster (Connected)')\" -ge {need} ] "
                              "&& exit 0; sleep 2; done; gluster peer status; exit 1", timeout=120))
        layout = ""
        if g["type"] == "replica":
            layout = "replica 3 arbiter 1" if g["arbiter"] else f"replica {int(g['replica'])}"
        elif g["type"] == "disperse":
            layout = f"disperse {len(bricks)} redundancy {int(g['redundancy'])}"
        brick_list = " ".join(f"{h['ip']}:{brick_dir}" for h in bricks)
        create = f"gluster volume create {vol} {layout} transport tcp {brick_list}".replace("  ", " ")
        if g["force"]:
            create += " force"
        steps.append(Step(f"Create volume {vol} ({g['type']})", _h(first), create,
                          skip_if=f"gluster volume info {vol} >/dev/null 2>&1"))
        steps.append(Step(f"Start volume {vol}", _h(first), f"gluster volume start {vol}",
                          skip_if=f"gluster volume info {vol} | grep -q 'Status: Started'"))

        mp = g["mount_point"]
        brick_ips = [b["ip"] for b in bricks]
        for h in hosts:
            src = "localhost" if h["gluster"] else first["ip"]
            backups = [ip for ip in brick_ips if ip != h["ip"] and ip != src][:2]
            if not h["gluster"]:
                steps.append(Step("Install glusterfs-client", _h(h),
                                  "apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q glusterfs-client",
                                  skip_if="command -v mount.glusterfs >/dev/null"))
            cmd, skip = selfheal.mount_step_args(h, cfg, src, backups)
            steps.append(Step(f"Mount {vol} at {mp} (systemd mount unit)", _h(h), cmd, skip_if=skip,
                              timeout=180))

    # 6. Keepalived VIP on managers
    k = cfg["keepalived"]
    if k["enabled"]:
        auth = k["auth_pass"] or "swarmvip"
        for idx, h in enumerate(managers):
            prio = max(50, 150 - idx * 10)
            track_script = ""
            track_ref = ""
            if k["track_container"]:
                c = k["track_container"]
                track_script = (
                    "vrrp_script chk_follow {\n"
                    f"    script \"/usr/bin/docker ps -q --filter name={c} --filter status=running | grep -q .\"\n"
                    "    interval 2\n    fall 2\n    rise 2\n    weight 60\n}\n"
                )
                track_ref = "    track_script {\n        chk_follow\n    }\n"
            conf = (
                "global_defs {\n    enable_script_security\n    script_user root\n}\n"
                f"{track_script}"
                "vrrp_instance SWARM_VIP {\n    state BACKUP\n"
                f"    interface {k['interface']}\n    virtual_router_id {int(k['router_id'])}\n"
                f"    priority {prio}\n    advert_int 1\n"
                f"    authentication {{\n        auth_type PASS\n        auth_pass {auth[:8]}\n    }}\n"
                f"    unicast_src_ip {h['ip']}\n    unicast_peer {{\n"
                + "".join(f"        {m['ip']}\n" for m in managers if m["id"] != h["id"])
                + "    }\n"
                f"    virtual_ipaddress {{\n        {k['vip']}\n    }}\n{track_ref}}}\n"
            )
            steps.append(Step("Install + configure keepalived", _h(h),
                              "(command -v keepalived >/dev/null || (apt-get update -q && "
                              "DEBIAN_FRONTEND=noninteractive apt-get install -y -q keepalived)) && "
                              f"printf %s {q(conf)} > /etc/keepalived/keepalived.conf && "
                              "systemctl enable keepalived && systemctl restart keepalived"))

    # 7. Labels so stacks can pin to brick hosts
    if g["enabled"]:
        bricks = [h for h in hosts if h["gluster"]]
        for h in bricks:
            steps.append(Step("Read swarm node id", _h(h), "docker info --format '{{.Swarm.NodeID}}'",
                              capture=f"node_{h['id']}"))
        for h in bricks:
            steps.append(Step(f"Label {h['name']} gluster=true", L,
                              f"docker node update --label-add gluster=true {{node_{h['id']}}}"))

    # 7b. Self-heal watchdog on every node (after mounts, so it never races the first mount)
    if selfheal.enabled(cfg):
        first_brick = next((h for h in hosts if h["gluster"]), None) if g["enabled"] else None
        for h in hosts:
            kick = first_brick is not None and h["id"] == first_brick["id"]
            cmd, skip = selfheal.install_step_args(h, cfg, kick)
            steps.append(Step("Install self-heal watchdog", _h(h), cmd, skip_if=skip))

    # 8. Add-on stacks
    steps += _addon_steps(cfg, L)
    return steps


def _vrf_steps(hosts, cfg):
    q = shlex.quote
    steps = []
    for v in cfg.get("vrfs", []):
        name, table = v["name"], int(v["table"])
        lines = [f"ExecStart=/bin/sh -c 'ip link show {name} >/dev/null 2>&1 || ip link add {name} type vrf table {table}'",
                 f"ExecStart=/bin/sh -c 'ip link set {name} up'"]
        lines += [f"ExecStart=/bin/sh -c 'ip link set {i} master {name}'" for i in v.get("interfaces", [])]
        unit = ("[Unit]\nDescription=VRF " + name + " (swarm-builder)\n"
                "After=network-online.target\nWants=network-online.target\nBefore=docker.service\n\n"
                "[Service]\nType=oneshot\nRemainAfterExit=yes\n" + "\n".join(lines) +
                "\n\n[Install]\nWantedBy=multi-user.target\n")
        path = f"/etc/systemd/system/swarm-vrf-{name}.service"
        for h in hosts:
            steps.append(Step(f"VRF {name} (table {table})", _h(h),
                              f"modprobe vrf && printf %s {q(unit)} > {path} && systemctl daemon-reload "
                              f"&& systemctl enable swarm-vrf-{name}.service && systemctl restart swarm-vrf-{name}.service "
                              f"&& ip -br link show {name}"))
    return steps


def _macvlan_steps(hosts, cfg, leader):
    q = shlex.quote
    steps = []
    for m in cfg.get("macvlans", []):
        name = m["name"]
        rng = ipaddress.ip_network(m.get("ip_range") or m["subnet"])
        chunks = _split_range(rng, len(hosts))
        for h, chunk in zip(hosts, chunks):
            cmd = f"docker network create --config-only --subnet {m['subnet']}"
            if m.get("gateway"):
                cmd += f" --gateway {m['gateway']}"
            cmd += f" --ip-range {chunk} -o parent={m['parent']} {q(name + '-cfg')}"
            steps.append(Step(f"Macvlan {name} config ({chunk})", _h(h), cmd,
                              skip_if=f"docker network inspect {q(name + '-cfg')} >/dev/null 2>&1"))
        steps.append(Step(f"Macvlan network {name}", leader,
                          f"docker network create -d macvlan --scope swarm --attachable "
                          f"--config-from {q(name + '-cfg')} {q(name)}",
                          skip_if=f"docker network inspect {q(name)} >/dev/null 2>&1"))
    return steps


def _addon_steps(cfg, leader):
    from . import addons

    q = shlex.quote
    mp = cfg["gluster"]["mount_point"]
    steps = []
    for key, on in cfg.get("addons", {}).items():
        if not on or key not in addons.RENDER:
            continue
        title = addons.CATALOG[key][0]
        if key == "npm":
            steps.append(Step("Create NPM database secret", leader,
                              "openssl rand -hex 24 | tr -d '\\n' | docker secret create npm_db_password -",
                              skip_if="docker secret inspect npm_db_password >/dev/null 2>&1"))
        dirs = " ".join(q(f"{mp}/{d}") for d in addons.DATA_DIRS[key])
        yml = addons.RENDER[key](mp)
        path = f"/opt/swarm-builder/stacks/{key}.yml"
        cmd = "mkdir -p /opt/swarm-builder/stacks"
        if dirs:
            cmd += f" {dirs}"
        cmd += f" && printf %s {q(yml)} > {path}"
        if "__LEADER__" in yml:
            cmd += f" && sed -i \"s/__LEADER__/$(hostname)/\" {path}"
        stack = "npm" if key == "npm" else key.replace("_", "-")
        cmd += f" && docker stack deploy --detach=true -c {path} {stack}"
        steps.append(Step(f"Deploy {title}", leader, cmd))
    return steps


def render(cmd, values, mask=True, secret_vars=(), known=None):
    """Fill {placeholders} from captured values. Only names that some step captures (or that are in
    values) count as placeholders; anything else in braces is left alone, so shell and Perl such as
    $nrconf{override_rc} survive untouched. known=None means "values plus any {name}" (old behaviour
    for callers that pass no plan)."""
    def sub(m):
        key = m.group(1)
        if known is not None and key not in values and key not in known:
            return m.group(0)
        if key not in values:
            return f"<{key}>"
        if mask and key in secret_vars:
            return "<redacted>"
        return values[key]
    return re.sub(r"\{([a-z_0-9]+)\}", sub, cmd)


def captures(steps):
    return {s.capture for s in steps if s.capture}


def plan_preview(steps):
    known = captures(steps)
    return [{"title": s.title, "host": s.host, "cmd": render(s.cmd, {}, known=known),
             "skip_if": render(s.skip_if, {}, known=known)} for s in steps]


# ---------------------------------------------------------------- execution

_running = set()
_lock = threading.Lock()


def start_build(db_path, client_id, kind="build"):
    """Kick off a build, repair or rolling upgrade in a background thread. Returns its id, or None
    if one is already running for this client. kind: build | repair | upgrade"""
    with _lock:
        if client_id in _running:
            return None
        _running.add(client_id)
    conn = db.connect(db_path)
    cur = conn.execute("INSERT INTO builds (client_id, kind) VALUES (?, ?)", (client_id, kind))
    build_id = cur.lastrowid
    conn.commit()
    conn.close()
    t = threading.Thread(target=_run, args=(db_path, client_id, build_id, kind), daemon=True)
    t.start()
    return build_id


def is_running(client_id):
    return client_id in _running


def plan_for(kind, hosts, cfg, status=None):
    if kind == "upgrade":
        return updates.upgrade_plan(hosts, cfg, status)
    if kind == "repair":
        errors = validate(hosts, cfg)
        if errors:
            raise PlanError(errors)
        return selfheal.repair_plan(hosts, cfg)
    return build_plan(hosts, cfg)


DONE_MSG = {
    "build": "Done. Your swarm lives. Try not to kill it.",
    "repair": "Repair done. Whatever was broken got a defibrillator.",
    "upgrade": "Rolling upgrade done. Every host patched, nobody noticed. The best kind of maintenance.",
}
STOP_MSG = {
    "build": "Build stopped here. Fix it and hit Build again; done steps get skipped.",
    "repair": "Repair stopped here. Fix it and run it again; done steps get skipped.",
    "upgrade": ("Upgrade stopped here. A drained host stays drained, which is safe: its work already runs "
                "elsewhere. Fix the problem and run the upgrade again; finished hosts are skipped."),
}
REBOOT_TIMEOUT = 900      # seconds a host gets to come back after a reboot
REBOOT_FIRST_WAIT = 20
REBOOT_POLL = 10
_sleep = time.sleep


def _wait_for_reboot(client, host, secret, old_boot, log):
    """Reconnect until the host answers with a different boot id. Returns a new session or None."""
    t0 = time.time()
    _sleep(REBOOT_FIRST_WAIT)
    while time.time() - t0 < REBOOT_TIMEOUT:
        try:
            ns = ssh.open_for(client, host, secret, timeout=8)
        except Exception:  # noqa: BLE001 - still booting
            _sleep(REBOOT_POLL)
            continue
        try:
            _, bid, _ = ns.run("cat /proc/sys/kernel/random/boot_id", timeout=20)
        except Exception:  # noqa: BLE001
            bid = ""
        if bid.strip() and bid.strip() != old_boot:
            log(f"   ... {host['name']} is back after {int(time.time() - t0)} s")
            return ns
        ns.close()
        _sleep(REBOOT_POLL)
    return None


def _run(db_path, client_id, build_id, kind="build"):
    conn = db.connect(db_path)
    log_lines = []

    def log(line):
        log_lines.append(line)
        conn.execute("UPDATE builds SET log=? WHERE id=?", ("\n".join(log_lines), build_id))
        conn.commit()

    sessions = {}
    status = "failed"
    try:
        client = conn.execute("SELECT * FROM clients WHERE id=?", (client_id,)).fetchone()
        hosts = conn.execute("SELECT * FROM hosts WHERE client_id=? ORDER BY position, id",
                             (client_id,)).fetchall()
        cfg = db.client_config(client)
        secret = crypto.decrypt(client["ssh_secret_enc"])
        from . import monitor
        steps = plan_for(kind, hosts, cfg, monitor.get(client_id))
        known = captures(steps)
        host_rows = {h["id"]: h for h in hosts}
        values = {}
        log(f"Plan has {len(steps)} steps. Here we go. Hold onto your packets.")
        for i, s in enumerate(steps, 1):
            hid = s.host["id"]
            if hid not in sessions:
                sess = ssh.open_for(client, host_rows[hid], secret)
                if sess.new_host_key:
                    conn.execute("UPDATE hosts SET host_key=? WHERE id=?", (sess.new_host_key, hid))
                    conn.commit()
                    log(f"   pinned host key for {s.host['name']}")
                sessions[hid] = sess
            sess = sessions[hid]
            prefix = f"[{i}/{len(steps)}] {s.host['name']}: {s.title}"
            if s.skip_if:
                code, _, _ = sess.run(render(s.skip_if, values, mask=False, known=known), timeout=60)
                if code == 0:
                    log(f"{prefix} ... {s.skip_msg}")
                    continue
            log(f"{prefix}\n   $ {render(s.cmd, values, secret_vars=s.secret_vars, known=known)}")
            code, out, err = sess.run(render(s.cmd, values, mask=False, known=known), timeout=s.timeout)
            if s.capture:
                values[s.capture] = out.strip()
                out = "(captured)" if s.capture.endswith("token") else out
            for line in (out.strip() + "\n" + err.strip()).strip().splitlines()[-15:]:
                log(f"   | {line}")
            if code != 0:
                log(f"   x exit {code}. {STOP_MSG.get(kind, STOP_MSG['build'])}")
                break
            if s.reboot_wait and "REBOOTING" in out:
                m = re.search(r"BOOTID (\S+)", out)
                sess.close()
                del sessions[hid]
                log(f"   ... waiting for {s.host['name']} to reboot and answer SSH again")
                ns = _wait_for_reboot(client, host_rows[hid], secret, m.group(1) if m else "", log)
                if ns is None:
                    log(f"   x {s.host['name']} didn't come back within {REBOOT_TIMEOUT // 60} minutes. "
                        + STOP_MSG.get(kind, STOP_MSG['build']))
                    break
                sessions[hid] = ns
        else:
            status = "ok"
            log(DONE_MSG.get(kind, DONE_MSG["build"]))
    except PlanError as e:
        log("Plan is invalid: " + "; ".join(e.args[0]))
    except Exception as e:  # noqa: BLE001 - surface anything to the log
        log(f"x {type(e).__name__}: {e}")
    finally:
        for s in sessions.values():
            s.close()
        conn.execute("UPDATE builds SET status=?, finished_at=CURRENT_TIMESTAMP, log=? WHERE id=?",
                     (status, "\n".join(log_lines), build_id))
        conn.commit()
        conn.close()
        with _lock:
            _running.discard(client_id)
        if kind == "upgrade":
            try:
                updates.start_check(db_path, client_id, refresh=False)
            except Exception:  # noqa: BLE001
                pass


def new_auth_pass():
    return secrets.token_hex(4)


def merge_config(base, patch):
    out = copy.deepcopy(base)
    for k, v in patch.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k].update(v)
        else:
            out[k] = v
    return out
