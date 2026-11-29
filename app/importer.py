"""Import an existing swarm: SSH to one manager, look around, touch nothing.

Every command in READ_CMDS is a read. There is no code path in here that writes to the target:
no `docker ... create/update/rm`, no `gluster ... set/start/stop`, no file writes. The test suite
checks this list against a deny-list, so a future "quick fix" that sneaks a write in fails CI.

Output: a plain dict (hosts, config, inventory, warnings) that views.py turns into a client.
Credentials found on the target (keepalived auth_pass etc.) are never stored.
"""
import ipaddress
import json
import os
import re
import secrets
import threading
import time

from . import builder, monitor, ssh

# name -> (command, needs_root). needs_root commands are retried as `sudo -n <command>` when the
# plain run fails and the SSH user isn't root, so they must stay single commands (sudoers-friendly).
# Nothing here changes state on the target.
READ_CMDS = {
    "swarm": ("docker info --format '{{json .Swarm}}'", False),
    "hostname": ("hostname", False),
    "nodes": ("docker node inspect $(docker node ls -q)", False),
    "services": ("docker service ls --format '{{json .}}'", False),
    "stacks": ("docker stack ls --format '{{json .}}'", False),
    "networks": ("ids=$(docker network ls -q --filter driver=overlay; "
                 "docker network ls -q --filter driver=macvlan); "
                 "[ -n \"$ids\" ] && docker network inspect $ids || echo '[]'", False),
    "peers": ("gluster peer status --xml", True),
    "volinfo": ("gluster volume info --xml", True),
    "mounts": ("findmnt -J -t fuse.glusterfs || echo '{}'", False),
    # One plain command (no shell loop) so a locked-down user can be allowed exactly this in sudoers.
    "keepalived": ("cat /etc/keepalived/keepalived.conf", True),
    "addrs": ("ip -4 -o addr show", False),
}

# Words that must never appear as a command verb in READ_CMDS. Checked by tests.
WRITE_VERBS = re.compile(r"\b(create|rm|remove|update|scale|deploy|promote|demote|join|leave|"
                         r"set|start|stop|restart|probe|detach|add-brick|remove-brick|replace-brick|"
                         r"heal\s+\S+\s+full|tee|mv|cp|chmod|chown|systemctl\s+(?!is-))\b")

_pending = {}            # token -> {"data":..., "secret_enc":..., "ts":...}
_pending_lock = threading.Lock()
PENDING_TTL = 1800


class DiscoveryError(Exception):
    """Discovery failed in a way worth showing the user."""


# ------------------------------------------------------------------ parsers (pure, tested)

def parse_json(out, default):
    try:
        return json.loads(out)
    except (TypeError, ValueError):
        return default


def parse_nodes(out):
    """docker node inspect (JSON array) -> list of node dicts."""
    nodes = []
    for n in parse_json(out, []) or []:
        spec, desc, status = n.get("Spec", {}), n.get("Description", {}), n.get("Status", {})
        mgr = n.get("ManagerStatus") or {}
        addr = status.get("Addr") or ""
        if (not addr or addr == "0.0.0.0") and mgr.get("Addr"):
            addr = mgr["Addr"].rsplit(":", 1)[0]
        nodes.append({
            "id": n.get("ID", ""),
            "hostname": desc.get("Hostname", ""),
            "ip": addr,
            "role": spec.get("Role", "worker"),
            "availability": spec.get("Availability", ""),
            "labels": spec.get("Labels") or {},
            "state": status.get("State", ""),
            "leader": bool(mgr.get("Leader")),
            "reachability": mgr.get("Reachability", ""),
            "engine": (desc.get("Engine") or {}).get("EngineVersion", ""),
        })
    # managers first, leader first, then by name: the builder treats host order as meaning
    nodes.sort(key=lambda x: (x["role"] != "manager", not x["leader"], x["hostname"].lower()))
    return nodes


def parse_networks(out):
    """docker network inspect -> (overlays, macvlans). Built-ins (ingress) are skipped."""
    overlays, macvlans = [], []
    for n in parse_json(out, []) or []:
        name, driver = n.get("Name", ""), n.get("Driver", "")
        labels = n.get("Labels") or {}
        ipam = ((n.get("IPAM") or {}).get("Config") or [{}])
        first = ipam[0] if ipam else {}
        if n.get("Ingress") or name in ("ingress", "docker_gwbridge"):
            continue
        if driver == "overlay":
            opts = n.get("Options") or {}
            overlays.append({"name": name, "subnet": first.get("Subnet", ""),
                             "attachable": bool(n.get("Attachable")),
                             "encrypted": "encrypted" in opts,
                             "stack": labels.get("com.docker.stack.namespace", "")})
        elif driver == "macvlan":
            opts = n.get("Options") or {}
            macvlans.append({"name": name, "parent": opts.get("parent", ""),
                             "subnet": first.get("Subnet", ""), "gateway": first.get("Gateway", ""),
                             "ip_range": first.get("IPRange", ""), "scope": n.get("Scope", "")})
    return overlays, macvlans


def parse_mounts(out):
    """findmnt -J -> [{"target": "/mnt/gluster", "source": "localhost:/gv0", "volume": "gv0"}]"""
    res = []
    for fs in (parse_json(out, {}) or {}).get("filesystems", []) or []:
        src = fs.get("source", "")
        res.append({"target": fs.get("target", ""), "source": src,
                    "volume": src.split(":", 1)[1].lstrip("/") if ":" in src else src})
    return res


def parse_volumes(out):
    """gluster volume info --xml -> richer than monitor.parse_volinfo (replica counts, arbiter)."""
    root = monitor._xml(out)
    if root is None:
        return []
    vols = []
    for v in root.iter("volume"):
        name = v.findtext("name")
        if name is None:
            continue

        def num(tag):
            try:
                return int(v.findtext(tag) or 0)
            except ValueError:
                return 0
        vols.append({
            "name": name, "status": v.findtext("statusStr") or "", "type": v.findtext("typeStr") or "",
            "replica": num("replicaCount"), "arbiter": num("arbiterCount"),
            "redundancy": num("redundancyCount"),
            "bricks": [b.findtext("name") or (b.text or "").strip() for b in v.iter("brick")],
        })
    return vols


_KA_TOKEN = re.compile(r"\{|\}|[^\s{}]+")


def parse_keepalived(text):
    """Pull vrrp_instance blocks out of keepalived.conf files. auth_pass is read and dropped.

    Returns [{"instance","state","interface","router_id","priority","vips":[...],"track_scripts":[...]}]
    """
    # strip comments, then tokenize braces so nesting works regardless of line layout
    clean = "\n".join(re.sub(r"[#!].*$", "", ln) for ln in (text or "").splitlines()
                      if not ln.startswith("### "))
    toks = _KA_TOKEN.findall(clean)
    out, i = [], 0
    while i < len(toks):
        if toks[i] == "vrrp_instance" and i + 2 < len(toks) and toks[i + 2] == "{":
            inst = {"instance": toks[i + 1], "state": "", "interface": "", "router_id": None,
                    "priority": None, "vips": [], "track_scripts": []}
            i += 3
            depth, block = 1, None
            while i < len(toks) and depth:
                t = toks[i]
                if t == "{":
                    depth += 1
                elif t == "}":
                    depth -= 1
                    if depth == 1:
                        block = None
                elif depth == 1 and t in ("virtual_ipaddress", "track_script"):
                    block = t
                elif depth == 2 and block == "virtual_ipaddress":
                    ip = t.split("/")[0]
                    if builder.IP_RE.match(ip):
                        inst["vips"].append(ip)
                elif depth == 2 and block == "track_script":
                    if t not in ("weight",) and not re.match(r"^-?\d+$", t):
                        inst["track_scripts"].append(t)
                elif depth == 1 and i + 1 < len(toks):
                    nxt = toks[i + 1]
                    if t == "state":
                        inst["state"] = nxt
                    elif t == "interface":
                        inst["interface"] = nxt
                    elif t == "virtual_router_id" and nxt.isdigit():
                        inst["router_id"] = int(nxt)
                    elif t == "priority" and nxt.isdigit():
                        inst["priority"] = int(nxt)
                i += 1
            out.append(inst)
        else:
            i += 1
    return out


# ------------------------------------------------------------------ assembling the import

def _brick_host(brick):
    return brick.rsplit(":", 1)[0] if ":" in brick else ""


def _common_brick_root(bricks):
    paths = [b.rsplit(":", 1)[1] for b in bricks if ":" in b]
    if not paths:
        return "/data/glusterfs"
    common = os.path.commonpath(paths) if len(paths) > 1 else os.path.dirname(paths[0])
    # /data/glusterfs/gv0/brick -> builder layout is <root>/<volume>/brick
    parts = common.rstrip("/").split("/")
    while len(parts) > 2 and parts[-1] in ("brick", "brick1", "bricks"):
        parts.pop()
    return "/".join(parts) or "/"


def _volume_type(t):
    t = (t or "").lower()
    if "disperse" in t:
        return "disperse"
    if "replicate" in t:
        return "replica"
    return "distributed"


def assemble(raw, manager_ip):
    """raw: {name: stdout} from READ_CMDS -> import proposal. Pure function, easy to test."""
    warnings = []
    swarm = parse_json(raw.get("swarm", ""), {}) or {}
    if swarm.get("LocalNodeState") != "active":
        raise DiscoveryError(f"{manager_ip} is not in an active swarm "
                           f"(state: {swarm.get('LocalNodeState') or 'unknown'}).")
    if not swarm.get("ControlAvailable"):
        raise DiscoveryError(f"{manager_ip} is a worker. Point the import at a manager "
                           "(workers can't list the swarm).")

    nodes = parse_nodes(raw.get("nodes", ""))
    if not nodes:
        raise DiscoveryError("docker node inspect returned nothing. Is the SSH user in the docker group?")
    overlays, macvlans = parse_networks(raw.get("networks", ""))
    services = monitor.parse_json_lines(raw.get("services", ""))
    stacks = monitor.parse_json_lines(raw.get("stacks", ""))
    peers = monitor.parse_peers(raw.get("peers", ""))
    volumes = parse_volumes(raw.get("volinfo", ""))
    mounts = parse_mounts(raw.get("mounts", ""))
    vrrp = parse_keepalived(raw.get("keepalived", ""))

    # Which nodes hold bricks? Bricks may be named by IP or hostname.
    brick_hosts = {_brick_host(b).lower() for v in volumes for b in v["bricks"]}
    hosts = []
    for n in nodes:
        if not builder.IP_RE.match(n["ip"] or "") or n["ip"] == "0.0.0.0":
            if n["id"] and n["id"] == swarm.get("NodeID"):
                n["ip"] = manager_ip          # the node we're logged in to: we know its address
        names = {n["ip"].lower(), n["hostname"].lower(), n["hostname"].split(".")[0].lower()}
        if not builder.IP_RE.match(n["ip"] or "") or n["ip"] == "0.0.0.0":
            warnings.append(f"Node {n['hostname']} has no usable IPv4 address ({n['ip']!r}); skipped.")
            continue
        hosts.append({"name": n["hostname"], "ip": n["ip"],
                      "role": "manager" if n["role"] == "manager" else "worker",
                      "gluster": bool(names & brick_hosts), "labels": n["labels"],
                      "leader": n["leader"], "state": n["state"],
                      "availability": n["availability"], "engine": n["engine"]})
    known = {h["ip"].lower() for h in hosts} | {h["name"].lower() for h in hosts} | \
            {h["name"].split(".")[0].lower() for h in hosts}
    stray = sorted(b for b in brick_hosts if b and b not in known)
    if stray:
        warnings.append("Gluster bricks on hosts that aren't swarm nodes (not imported as hosts): "
                        + ", ".join(stray))
    if [h for h in hosts if h["role"] == "manager"] and len([h for h in hosts if h["role"] == "manager"]) % 2 == 0:
        warnings.append("Even number of managers. It works, but Raft would like a word.")

    cfg = builder.default_config()
    cfg["install_docker"] = False
    cfg["networks"] = [{k: o[k] for k in ("name", "subnet", "attachable", "encrypted")}
                       for o in overlays if not o["stack"]]
    cfg["macvlans"] = [{k: m[k] for k in ("name", "parent", "subnet", "gateway", "ip_range")}
                       for m in macvlans if m["parent"] and m["subnet"]]
    cfg["addons"] = {k: False for k in cfg["addons"]}

    g = cfg["gluster"]
    started = [v for v in volumes if v["status"].lower() == "started"] or volumes
    if started:
        mounted = {m["volume"]: m["target"] for m in mounts}
        main = next((v for v in started if mounted.get(v["name"]) == "/mnt/gluster"), None) \
            or next((v for v in started if v["name"] in mounted), started[0])
        g.update(enabled=True, install=False, force=False, volume=main["name"],
                 type=_volume_type(main["type"]),
                 replica=main["replica"] or 3, arbiter=bool(main["arbiter"]),
                 redundancy=main["redundancy"] or 1,
                 brick_root=_common_brick_root(main["bricks"]),
                 mount_point=mounted.get(main["name"], g["mount_point"]))
        g["monitor_volumes"] = [v["name"] for v in started]
        g["mounts"] = sorted({m["target"] for m in mounts if m["target"]}) or [g["mount_point"]]
        if not mounts:
            warnings.append("No GlusterFS FUSE mount found on the manager; monitoring assumes "
                            f"{g['mount_point']}. Fix it under Build if that's wrong.")
    else:
        g.update(enabled=False, install=False)
        if raw.get("peers", "").strip() == "" and raw.get("volinfo", "").strip() == "":
            warnings.append("No Gluster found (or gluster needs root and sudo -n was refused).")

    k = cfg["keepalived"]
    vips = []
    for inst in vrrp:
        for ip in inst["vips"]:
            vips.append({"vip": ip, "instance": inst["instance"], "router_id": inst["router_id"],
                         "interface": inst["interface"], "track": inst["track_scripts"]})
    if vips:
        first = vips[0]
        k.update(enabled=True, vip=first["vip"], interface=first["interface"] or k["interface"],
                 router_id=first["router_id"] or k["router_id"], auth_pass="",
                 track_container="")
        k["vips"] = vips
    elif raw.get("keepalived", "").strip():
        warnings.append("Found keepalived config but no vrrp_instance with a VIP in it.")
    # VIPs that are live on the manager's interfaces but not in any keepalived.conf we could read
    # (scripts that add them, a containerised keepalived...). Report, don't invent.
    cfg_vips = {v["vip"] for v in vips}
    node_ips = {h["ip"] for h in hosts}
    extra = []
    for ln in raw.get("addrs", "").splitlines():
        p = ln.split()
        if len(p) >= 4 and p[2] == "inet":
            ip, _, plen = p[3].partition("/")
            if plen == "32" and ip not in cfg_vips and ip not in node_ips \
                    and not ip.startswith("127.") and _is_lan(ip, node_ips):
                extra.append(ip)
    if extra:
        warnings.append("Extra /32 addresses on the manager that keepalived.conf doesn't explain: "
                        + ", ".join(extra) + ". Add them as VIPs under Build if they're yours.")

    cfg["build_locked"] = True
    cfg["imported"] = {
        "at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
        "from": manager_ip,
        "via": raw.get("hostname", "").strip(),
        "cluster_id": ((swarm.get("Cluster") or {}).get("ID") or "")[:12],
        "node_labels": {h["name"]: h["labels"] for h in hosts if h["labels"]},
        "stacks": [{"name": s.get("Name"), "services": s.get("Services")} for s in stacks],
        "service_count": len(services),
        "stack_networks": sorted(o["name"] for o in overlays if o["stack"]),
        "volumes": [{k2: v[k2] for k2 in ("name", "type", "status", "replica", "arbiter", "bricks")}
                    for v in volumes],
        "mounts": mounts,
        "peers": peers,
    }
    return {"hosts": hosts, "config": cfg, "warnings": warnings, "services": services}


def _is_lan(ip, node_ips):
    try:
        a = ipaddress.ip_address(ip)
        return any(a in ipaddress.ip_network(f"{n}/24", strict=False) for n in node_ips)
    except ValueError:
        return False


# ------------------------------------------------------------------ SSH side

def run_reads(sess):
    """Run READ_CMDS on an open ssh.Session. Never raises for one failed read."""
    raw, notes = {}, []
    root = sess.run("id -u", timeout=10, sudo=False)[1].strip() == "0"
    for name, (cmd, needs_root) in READ_CMDS.items():
        code, out, err = sess.run(cmd, timeout=60)
        if code != 0 and needs_root and not root and not sess.use_sudo:
            code, out, err = sess.run(f"sudo -n {cmd}", timeout=60, sudo=False)
        if code != 0 and not (name == "keepalived" and "No such file" in err):
            notes.append(f"{name}: exit {code} {err.strip()[:120]}")
        raw[name] = out if code == 0 else ""
    return raw, notes


def discover(ip, port, user, auth, secret, use_sudo=False):
    """SSH to one manager, read everything, return the proposal (plus the pinned host key)."""
    if not builder.IP_RE.match(ip or ""):
        raise DiscoveryError("Manager address must be an IPv4 address.")
    try:
        with ssh.Session(ip, port, user, auth, secret, use_sudo=use_sudo, timeout=10) as s:
            raw, notes = run_reads(s)
            host_key = s.new_host_key or ""
    except ssh.HostKeyMismatch as e:
        raise DiscoveryError(str(e)) from e
    except ValueError as e:
        raise DiscoveryError(str(e)) from e
    except Exception as e:  # noqa: BLE001 - paramiko/socket zoo
        raise DiscoveryError(f"SSH to {ip} failed: {type(e).__name__}: {e}"[:300]) from e
    result = assemble(raw, ip)
    result["notes"] = notes
    result["manager_ip"] = ip
    result["manager_host_key"] = host_key
    return result


# ------------------------------------------------------------------ pending imports (preview step)

def stash(data, ssh_fields):
    """Keep a discovery result between 'Discover' and 'Save'. ssh_fields has the secret encrypted."""
    token = secrets.token_urlsafe(18)
    now = time.time()
    with _pending_lock:
        for t in [t for t, v in _pending.items() if now - v["ts"] > PENDING_TTL]:
            _pending.pop(t, None)
        _pending[token] = {"data": data, "ssh": ssh_fields, "ts": now}
    return token


def take(token, peek=False):
    with _pending_lock:
        item = _pending.get(token)
        if item and time.time() - item["ts"] > PENDING_TTL:
            _pending.pop(token, None)
            return None
        if item and not peek:
            _pending.pop(token, None)
        return item
