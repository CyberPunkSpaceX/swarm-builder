"""Background poller: SSH to every host, collect swarm / gluster / host health, cache it."""
import json
import shlex
import threading
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor

from . import crypto, db, ssh

_cache = {}          # client_id -> status dict
_cache_lock = threading.Lock()

HOST_CMD = (
    "echo LOAD $(cut -d' ' -f1-3 /proc/loadavg); echo CPUS $(nproc); "
    "free -b | awk '/^Mem:/{print \"MEM\",$2,$7}'; "
    "df -B1 --output=size,avail / | tail -1 | awk '{print \"DISK\",$1,$2}'; "
    "echo UP $(cut -d. -f1 /proc/uptime); "
    "echo SWARM $(docker info --format '{{.Swarm.LocalNodeState}}' 2>/dev/null || echo none); "
    # mountpoint alone says "yes" for some dead FUSE mounts; a stat with a timeout catches those.
    "for mp in __MPS__; do (mountpoint -q \"$mp\" && timeout 5 stat -t \"$mp\" >/dev/null 2>&1"
    " && echo MOUNT \"$mp\" yes || echo MOUNT \"$mp\" no); done; "
    # Gluster capacity: df on each FUSE mount (= whole volume) and on the brick disk. Plain df, no
    # root needed. timeout so a wedged FUSE mount can't hang the poll.
    "for mp in __MPS__; do mountpoint -q \"$mp\" && timeout 5 df -B1 --output=size,used,avail \"$mp\" 2>/dev/null"
    " | tail -1 | awk -v m=\"$mp\" '{print \"GSIZE\",m,$1,$2,$3}'; done; "
    "(timeout 5 df -B1 --output=size,used,avail __BRICK__ 2>/dev/null | tail -1 | awk '{print \"BRICK\",$1,$2,$3}'); "
    "(systemctl is-active glusterd 2>/dev/null | sed 's/^/GLUSTERD /' || true); "
    "(systemctl is-active keepalived 2>/dev/null | sed 's/^/KEEPALIVED /' || true); "
    "(systemctl is-active swarm-selfheal.timer 2>/dev/null | sed 's/^/SELFHEAL /' || true); "
    "(tail -n 1 /var/lib/swarm-selfheal/actions.log 2>/dev/null | sed 's/^/HEALLAST /' || true); "
    "ip -4 -o addr show | awk '{print \"ADDR\",$4}'"
)


def parse_host(out):
    r = {"addrs": [], "mounts": {}, "gsize": {}}
    for line in out.splitlines():
        parts = line.split()
        if not parts:
            continue
        k, v = parts[0], parts[1:]
        try:
            if k == "LOAD":
                r["load"] = [float(x) for x in v]
            elif k == "CPUS":
                r["cpus"] = int(v[0])
            elif k == "MEM":
                total, avail = int(v[0]), int(v[1])
                r["mem_total"], r["mem_used_pct"] = total, round(100 * (total - avail) / total, 1)
            elif k == "DISK":
                size, avail = int(v[0]), int(v[1])
                r["disk_total"], r["disk_used_pct"] = size, round(100 * (size - avail) / size, 1)
            elif k == "UP":
                r["uptime_s"] = int(v[0])
            elif k == "SWARM":
                r["swarm"] = v[0] if v else "none"
            elif k == "MOUNT":
                if len(v) == 1:          # old single-mount format: "MOUNT yes"
                    r["mounts"]["?"] = v[0] == "yes"
                else:
                    r["mounts"][v[0]] = v[-1] == "yes"
                r["gluster_mounted"] = all(r["mounts"].values())
            elif k == "GSIZE":
                r["gsize"][v[0]] = {"total": int(v[1]), "used": int(v[2]), "avail": int(v[3])}
            elif k == "BRICK":
                r["brick_disk"] = {"total": int(v[0]), "used": int(v[1]), "avail": int(v[2])}
            elif k == "GLUSTERD":
                r["glusterd"] = v[0]
            elif k == "KEEPALIVED":
                r["keepalived"] = v[0]
            elif k == "SELFHEAL":
                r["selfheal"] = v[0]
            elif k == "HEALLAST":
                r["heal_last"] = " ".join(v)[:200]
            elif k == "ADDR":
                r["addrs"].append(v[0].split("/")[0])
        except (ValueError, IndexError, ZeroDivisionError):
            continue
    return r


def parse_json_lines(out):
    rows = []
    for line in out.splitlines():
        line = line.strip()
        if line:
            try:
                rows.append(json.loads(line))
            except ValueError:
                pass
    return rows


def _xml(out):
    try:
        root = ET.fromstring(out.strip())
    except ET.ParseError:
        return None
    return root


def parse_peers(out):
    root = _xml(out)
    if root is None:
        return []
    return [{"hostname": p.findtext("hostname"),
             "connected": p.findtext("connected") == "1",
             "state": p.findtext("stateStr")}
            for p in root.iter("peer")]


def parse_volinfo(out):
    root = _xml(out)
    if root is None:
        return []
    vols = []
    for v in root.iter("volume"):
        if v.findtext("name") is None:
            continue
        vols.append({"name": v.findtext("name"), "status": v.findtext("statusStr"),
                     "type": v.findtext("typeStr"),
                     "bricks": [b.findtext("name") or (b.text or "").strip()
                                for b in v.iter("brick")]})
    return vols


def parse_volstatus(out):
    """-> {volname: [{"brick": "ip:/path", "online": bool}]}"""
    root = _xml(out)
    if root is None:
        return {}
    res = {}
    for v in root.iter("volume"):
        name = v.findtext("volName")
        if not name:
            continue
        nodes = []
        for n in v.iter("node"):
            path = n.findtext("path") or ""
            if not path.startswith("/"):
                continue  # self-heal daemon etc.
            nodes.append({"brick": f"{n.findtext('hostname')}:{path}",
                          "online": n.findtext("status") == "1"})
        res[name] = nodes
    return res


def parse_heal(out):
    total = 0
    for line in out.splitlines():
        if line.startswith("Number of entries:"):
            try:
                total += int(line.split(":", 1)[1].strip())
            except ValueError:
                pass
    return total


def mount_points(cfg):
    g = cfg["gluster"]
    return g.get("mounts") or [g["mount_point"]]


def volumes_to_watch(cfg):
    g = cfg["gluster"]
    return g.get("monitor_volumes") or [g["volume"]]


def vip_list(cfg):
    """All VIPs to track: the builder's one VIP plus any imported/extra ones."""
    k = cfg["keepalived"]
    if not k.get("enabled"):
        return []
    vips = [v["vip"] for v in k.get("vips") or [] if v.get("vip")]
    if k.get("vip") and k["vip"] not in vips:
        vips.insert(0, k["vip"])
    return vips


def _read(s, cmd, timeout):
    """Run a read; gluster wants root, so a non-root user without use_sudo retries via sudo -n."""
    code, out, err = s.run(cmd, timeout=timeout)
    if code != 0 and not s.use_sudo and s.user != "root":
        code, out, err = s.run(f"sudo -n {cmd}", timeout=timeout, sudo=False)
    return code, out, err


def gluster_reads(s, cfg):
    """All Gluster reads from one host. Never run these on several hosts at once: glusterd takes a
    cluster-wide lock for `volume status`, so parallel callers get refused and come back empty."""
    _, peers, _ = _read(s, "gluster peer status --xml", 20)
    _, vinfo, _ = _read(s, "gluster volume info --xml", 20)
    _, vstat, _ = _read(s, "gluster volume status all --xml", 30)
    g = {"peers": parse_peers(peers), "volumes": parse_volinfo(vinfo),
         "volstatus": parse_volstatus(vstat)}
    names = {v["name"] for v in g["volumes"]}
    heal = {}
    for vol in volumes_to_watch(cfg):
        if vol in names:
            _, hout, _ = _read(s, f"gluster volume heal {shlex.quote(vol)} info", 30)
            heal[vol] = parse_heal(hout)
    g["heal"] = heal
    g["heal_pending"] = sum(heal.values()) if heal else None
    return g


def gluster_complete(g, cfg):
    """True when every watched volume that exists also came back with brick status."""
    names = {v["name"] for v in g.get("volumes") or []}
    want = [v for v in volumes_to_watch(cfg) if v in names]
    return bool(names) and all(g["volstatus"].get(v) for v in want)


def collect(client, hosts, cfg, secret, pin_cb=None):
    mps = " ".join(shlex.quote(m) for m in mount_points(cfg))
    vips = vip_list(cfg)
    result = {"ts": time.time(), "hosts": {}, "swarm": {}, "gluster": {}, "vip": None,
              "vips": {v: None for v in vips}}

    def one(h):
        info = {"reachable": False}
        try:
            with ssh.open_for(client, h, secret, timeout=5) as s:
                if s.new_host_key and pin_cb:
                    pin_cb(h["id"], s.new_host_key)
                code, out, err = s.run(HOST_CMD.replace("__MPS__", mps).replace(
                    "__BRICK__", shlex.quote(cfg["gluster"]["brick_root"] or "/")), timeout=25)
                info.update(parse_host(out))
                info["reachable"] = True
                extra = {}
                if h["role"] == "manager" and info.get("swarm") == "active":
                    _, nodes, _ = s.run("docker node ls --format '{{json .}}'", timeout=20)
                    _, svcs, _ = s.run("docker service ls --format '{{json .}}'", timeout=20)
                    extra["nodes"] = parse_json_lines(nodes)
                    extra["services"] = parse_json_lines(svcs)
                info["_extra"] = extra
        except Exception as e:  # noqa: BLE001
            info["error"] = f"{type(e).__name__}: {e}"[:200]
        return h, info

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(one, hosts))

    for h, info in results:
        extra = info.pop("_extra", {})
        result["hosts"][h["id"]] = info
        # first manager that answers is our source of truth for the swarm
        if "nodes" in extra and not result["swarm"]:
            result["swarm"] = {"nodes": extra["nodes"], "services": extra["services"],
                               "source": h["name"]}
        for vip in vips:
            if vip in info.get("addrs", []):
                result["vips"][vip] = h["name"]
        if vips and result["vips"].get(vips[0]):
            result["vip"] = result["vips"][vips[0]]

    # Volume capacity: every client of a volume sees the same df, so take the first host that has it.
    storage = {}
    for _h, info in results:
        for mp, sz in (info.get("gsize") or {}).items():
            storage.setdefault(mp, sz)
    result["storage"] = storage

    # Gluster: one host at a time, in host order. Stop at the first complete answer; if a host
    # comes back partial (lock contention, a sick glusterd), try the next and keep the best.
    if cfg["gluster"]["enabled"]:
        best = None
        for h, info in results:
            if not (h["gluster"] and info.get("glusterd") == "active"):
                continue
            for attempt in range(2):
                try:
                    with ssh.open_for(client, h, secret, timeout=5) as s:
                        g = gluster_reads(s, cfg)
                except Exception:  # noqa: BLE001
                    break
                g["source"] = h["name"]
                if best is None or len(g["volstatus"]) > len(best["volstatus"]):
                    best = g
                if gluster_complete(g, cfg):
                    break
                time.sleep(1.5)
            if best and gluster_complete(best, cfg):
                break
        if best:
            result["gluster"] = best
    return result


def summarize(status, hosts, cfg):
    """Traffic-light summary for the dashboard and client list."""
    if not status:
        return {"overall": "unknown", "swarm": "unknown", "gluster": "unknown", "hosts": "unknown",
                "vips": "unknown"}
    hs = status["hosts"]
    up = sum(1 for h in hosts if hs.get(h["id"], {}).get("reachable"))
    host_state = "ok" if up == len(hosts) else ("down" if up == 0 else "warn")

    nodes = status.get("swarm", {}).get("nodes") or []
    if not nodes:
        swarm_state = "down"
    else:
        bad = [n for n in nodes if n.get("Status") != "Ready"
               or n.get("ManagerStatus") == "Unreachable"]
        swarm_state = "ok" if not bad else "warn"

    if not cfg["gluster"]["enabled"]:
        gl_state = "off"
    else:
        gl = status.get("gluster") or {}
        vs = gl.get("volstatus") or {}
        bricks = [b for vol in volumes_to_watch(cfg) for b in vs.get(vol, [])]
        missing = [vol for vol in volumes_to_watch(cfg) if not vs.get(vol)]
        peers = gl.get("peers") or []
        if not bricks:
            gl_state = "down"
        elif missing:
            gl_state = "warn"
        elif all(b["online"] for b in bricks) and all(p["connected"] for p in peers) \
                and not gl.get("heal_pending"):
            gl_state = "ok"
        else:
            gl_state = "warn"
    vips = vip_list(cfg)
    held = status.get("vips") or {}
    if vips and any(not held.get(v) for v in vips):
        vip_state = "down" if not any(held.get(v) for v in vips) else "warn"
    else:
        vip_state = "ok" if vips else "off"
    states = [host_state, swarm_state] + ([vip_state] if vip_state != "off" else []) + ([gl_state] if gl_state != "off" else [])
    overall = "down" if "down" in states else ("warn" if "warn" in states else "ok")
    return {"overall": overall, "swarm": swarm_state, "gluster": gl_state, "hosts": host_state,
            "vips": vip_state}


def get(client_id):
    with _cache_lock:
        return _cache.get(client_id)


def poll_client(db_path, client_id):
    conn = db.connect(db_path)
    try:
        client = conn.execute("SELECT * FROM clients WHERE id=?", (client_id,)).fetchone()
        if client is None:
            return None
        hosts = conn.execute("SELECT * FROM hosts WHERE client_id=? ORDER BY position, id",
                             (client_id,)).fetchall()
        if not hosts or not client["ssh_secret_enc"]:
            return None
        cfg = db.client_config(client)
        secret = crypto.decrypt(client["ssh_secret_enc"])
        pins = []
        status = collect(client, hosts, cfg, secret, pin_cb=lambda hid, k: pins.append((k, hid)))
        for k, hid in pins:
            conn.execute("UPDATE hosts SET host_key=? WHERE id=? AND host_key=''", (k, hid))
        conn.commit()
        with _cache_lock:
            _cache[client_id] = status
        return status
    finally:
        conn.close()


def start_poller(db_path, interval):
    def loop():
        while True:
            try:
                conn = db.connect(db_path)
                ids = [r["id"] for r in conn.execute("SELECT id FROM clients")]
                conn.close()
                for cid in ids:
                    try:
                        poll_client(db_path, cid)
                    except Exception:  # noqa: BLE001
                        pass
            except Exception:  # noqa: BLE001
                pass
            time.sleep(interval)

    t = threading.Thread(target=loop, daemon=True, name="poller")
    t.start()
    return t
