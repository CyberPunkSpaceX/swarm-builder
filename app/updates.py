"""Update checker + rolling upgrade.

Checker (read-only, safe on imported clusters): per host it reports OS package updates (with the
security ones split out), Docker engine and GlusterFS versions with what apt/dnf would move them
to, whether a reboot is pending, and which Swarm services would blip or go dark while that host
is in maintenance. Then it says, in plain words, what to do about it.

Rolling upgrade: one host at a time, the Keepalived VIP holder last.
    check what it needs -> Swarm preflight (Raft quorum, every other node Ready/Active)
    -> Gluster preflight (peers, every brick online, zero heals, no split-brain, replica >= 3)
    -> drain -> wait until its tasks run elsewhere -> hand its VIPs to a healthy node
    -> apt/dnf upgrade (needrestart in list-only mode, swarm-selfheal paused)
    -> reboot if needed -> docker, glusterd, mounts (systemd units only) back
    -> node Ready -> bricks online + heals back to zero -> active -> next host.
Every gate re-checks live. If anything looks off it stops with the node still drained, which is
the safe place to stop: its work already runs elsewhere.

Lessons baked in:
* needrestart once restarted a service that owned hand-made Gluster mounts and killed every
  mount on a node. So: NEEDRESTART_MODE=l (list, never restart) plus the needrestart override
  file from selfheal, and mounts only ever come back via `systemctl restart <unit>.mount`.
* A Gluster package upgrade leaves old brick processes running; the clean way back is a reboot,
  so a changed glusterfs package always means a reboot of that (already drained) host.

Shell below is plain strings with __TOKENS__, never f-strings, and never uses ${var} with a
lowercase name: builder.render() treats {lowercase} as a placeholder for captured values.
"""
import calendar
import json
import re
import shlex
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import crypto, db, monitor, ssh

MARK = "/var/lib/swarm-builder/upgrade"

DEFAULTS = {
    "reboot": "needed",          # needed | always
    "converge_timeout": 600,     # seconds to wait for services to settle elsewhere after a drain
    "heal_timeout": 3600,        # seconds to wait for Gluster heals after a host comes back
    "only_hosts": [],            # host ids; empty = all hosts
    "unlocked": False,           # imported clients: allow upgrades without unlocking builds
}


def options(cfg):
    out = dict(DEFAULTS)
    out.update(cfg.get("updates") or {})
    return out


# ---------------------------------------------------------------------------- checker

CHECK_CMD = r'''
export LC_ALL=C
. /etc/os-release 2>/dev/null; echo "OS $PRETTY_NAME"
echo "KERNEL $(uname -r)"
echo "NEWESTKERNEL $(ls /boot/vmlinuz-* 2>/dev/null | sed 's|^/boot/vmlinuz-||' | sort -V | tail -1)"
[ -f /var/run/reboot-required ] && echo "REBOOTFILE $(tr '\n' ' ' < /var/run/reboot-required.pkgs 2>/dev/null)"
echo "UPTIME $(cut -d. -f1 /proc/uptime)"
if command -v apt-get >/dev/null 2>&1; then
  echo "PKGMGR apt"
  echo "LISTS $(stat -c %Y /var/lib/apt/periodic/update-success-stamp /var/cache/apt/pkgcache.bin 2>/dev/null | sort -n | tail -1)"
  apt-get -s -o Debug::NoLocking=1 --with-new-pkgs upgrade 2>/dev/null | grep '^Inst ' | sed 's/^/APT /'
  apt-mark showhold 2>/dev/null | sed 's/^/HELD /'
  for p in docker-ce docker.io moby-engine containerd.io glusterfs-server glusterfs-client keepalived; do
    v=$(dpkg-query -W -f='${db:Status-Abbrev} ${Version}' "$p" 2>/dev/null) || continue
    case "$v" in ii*) echo "PKG $p ${v##* }";; esac
  done
elif command -v dnf >/dev/null 2>&1; then
  echo "PKGMGR dnf"
  dnf -q -C check-update 2>/dev/null | awk 'NF==3 && $1 ~ /\./ {print "DNF", $1, $2, $3}'
  dnf -q -C updateinfo list --security 2>/dev/null | awk 'NF>=3 {print "DNFSEC", $3}'
  for p in docker-ce moby-engine containerd.io glusterfs-server keepalived; do
    v=$(rpm -q --qf '%{VERSION}-%{RELEASE}' "$p" 2>/dev/null) && echo "PKG $p $v"
  done
  if command -v needs-restarting >/dev/null 2>&1; then needs-restarting -r >/dev/null 2>&1 || echo "REBOOTFILE needs-restarting"; fi
else
  echo "PKGMGR unknown"
fi
dv=$(docker version --format '{{.Server.Version}}' 2>/dev/null | head -1)
[ -n "$dv" ] || dv=$(docker --version 2>/dev/null | sed 's/^Docker version \([^,]*\).*/\1/')
echo "DOCKER $dv"
echo "GLUSTER $(glusterfs --version 2>/dev/null | head -1 | awk '{print $2}')"
'''

REFRESH_CMD = ("export DEBIAN_FRONTEND=noninteractive; "
               "if command -v apt-get >/dev/null 2>&1; then "
               "timeout 300 apt-get -qq -o DPkg::Lock::Timeout=120 update; "
               "elif command -v dnf >/dev/null 2>&1; then timeout 300 dnf -q makecache; fi")

NEEDRESTART_CMD = "command -v needrestart >/dev/null 2>&1 && needrestart -b -r l 2>/dev/null"

# Swarm layout from one manager: who runs where, and what each service is allowed to run on.
SWARM_CMD = r'''
echo "### nodes"
docker node ls -q | xargs -r docker node inspect --format '{{.ID}}|{{.Description.Hostname}}|{{.Status.Addr}}|{{.Spec.Role}}|{{json .Spec.Labels}}|{{json .ManagerStatus}}'
echo "### services"
docker service ls -q | xargs -r docker service inspect --format '{{.Spec.Name}}|{{json .Spec.Mode}}|{{json .Spec.TaskTemplate.Placement}}'
echo "### tasks"
docker node ls -q | xargs -r docker node ps --filter desired-state=running --format '{{.Node}}|{{.Name}}|{{.CurrentState}}'
'''

INST_RE = re.compile(r"^Inst (\S+) (?:\[(\S+)\] )?\((\S+) (.*)\)")
DOCKER_PKGS = ("docker-ce", "docker.io", "moby-engine")
GLUSTER_PKGS = ("glusterfs-server", "glusterfs-client")


def parse_check(out):
    r = {"os": "", "kernel": "", "newest_kernel": "", "pkgmgr": "unknown", "updates": [],
         "held": [], "pkgs": {}, "docker": "", "gluster": "", "reboot_file": False,
         "reboot_pkgs": "", "lists_ts": None, "uptime_s": None}
    for line in out.splitlines():
        k, _, v = line.partition(" ")
        v = v.strip()
        if k == "OS":
            r["os"] = v
        elif k == "KERNEL":
            r["kernel"] = v
        elif k == "NEWESTKERNEL":
            r["newest_kernel"] = v
        elif k == "REBOOTFILE":
            r["reboot_file"], r["reboot_pkgs"] = True, v
        elif k == "UPTIME" and v.isdigit():
            r["uptime_s"] = int(v)
        elif k == "PKGMGR":
            r["pkgmgr"] = v
        elif k == "LISTS" and v.isdigit():
            r["lists_ts"] = int(v)
        elif k == "APT":
            m = INST_RE.match(v)
            if m:
                origin = m.group(4)
                r["updates"].append({"name": m.group(1), "from": m.group(2) or "", "to": m.group(3),
                                     "security": "security" in origin.lower()})
        elif k == "DNF":
            p = v.split()
            if len(p) == 3:
                r["updates"].append({"name": p[0].rsplit(".", 1)[0], "from": "", "to": p[1],
                                     "security": False, "_nevra": p[0]})
        elif k == "DNFSEC":
            sec = v
            for u in r["updates"]:
                if sec.startswith(u["name"] + "-"):
                    u["security"] = True
        elif k == "HELD" and v:
            r["held"].append(v)
        elif k == "PKG":
            p = v.split(None, 1)
            if len(p) == 2:
                r["pkgs"][p[0]] = p[1]
        elif k == "DOCKER":
            r["docker"] = v
        elif k == "GLUSTER":
            r["gluster"] = v
    for u in r["updates"]:
        u.pop("_nevra", None)
    return r


def parse_needrestart(out):
    svcs, ksta = [], None
    for line in out.splitlines():
        if line.startswith("NEEDRESTART-SVC:"):
            svcs.append(line.split(":", 1)[1].strip())
        elif line.startswith("NEEDRESTART-KSTA:"):
            try:
                ksta = int(line.split(":", 1)[1])
            except ValueError:
                pass
    return {"services": svcs, "kernel_status": ksta}


def _candidate(host, names):
    for u in host["updates"]:
        if u["name"] in names:
            return u
    return None


def _ver(v):
    """'5:27.3.1-1~ubuntu.24.04~noble' -> '27.3.1', '11.1-4ubuntu0.1' -> '11.1'."""
    v = (v or "").split(":", 1)[-1]
    return re.split(r"[-~+]", v)[0]


def _shown(a, b):
    """Short versions for a from -> to line; full ones when only the packaging revision moved."""
    if _ver(a) != _ver(b):
        return _ver(a), _ver(b)
    return (a or "").split(":", 1)[-1], (b or "").split(":", 1)[-1]


def _major(v):
    return _ver(v).split(".")[0]


def reboot_needed(h):
    nr = h.get("needrestart") or {}
    return bool(h.get("reboot_file")
                or (h.get("newest_kernel") and h.get("kernel") and h["newest_kernel"] != h["kernel"])
                or nr.get("kernel_status") in (2, 3))


def advise_host(h):
    """-> {"level": ok|info|warn|urgent|unknown, "messages": [...]}"""
    if not h or h.get("error"):
        return {"level": "unknown",
                "messages": [f"Couldn't check: {h.get('error') if h else 'not checked yet'}"]}
    msgs, level = [], "ok"
    order = ["ok", "info", "warn", "urgent"]

    def bump(lv):
        nonlocal level
        if order.index(lv) > order.index(level):
            level = lv

    sec = [u for u in h["updates"] if u["security"]]
    other = len(h["updates"]) - len(sec)
    if sec:
        bump("urgent")
        names = ", ".join(u["name"] for u in sec[:6]) + (" …" if len(sec) > 6 else "")
        msgs.append(f"{len(sec)} security update{'s' if len(sec) != 1 else ''} ({names}). "
                    "Patch this week, ideally before the internet notices.")
    d = _candidate(h, DOCKER_PKGS)
    if d:
        bump("warn")
        fr, to = _shown(d["from"], d["to"])
        msgs.append(f"Docker {fr or h['docker']} → {to}. The engine restarts, "
                    "so the rolling upgrade drains the node first and nobody notices.")
    g = _candidate(h, GLUSTER_PKGS)
    if g:
        bump("warn")
        jump = _major(g["from"]) and _major(g["to"]) != _major(g["from"])
        fr, to = _shown(g["from"], g["to"])
        msgs.append(f"GlusterFS {fr or h['gluster']} → {to}."
                    + (" Major version jump: upgrade every brick host in the same run, then bump the "
                       "cluster op-version by hand." if jump else "")
                    + " The host reboots afterwards so the bricks restart on the new version.")
    if reboot_needed(h):
        bump("warn")
        why = []
        if h.get("newest_kernel") and h["newest_kernel"] != h.get("kernel"):
            why.append(f"kernel {h['newest_kernel']} installed, still running {h['kernel']}")
        if h.get("reboot_pkgs"):
            why.append("asked for by " + h["reboot_pkgs"][:80])
        msgs.append("Reboot pending" + (f" ({'; '.join(why)})" if why else "") +
                    ". Until then the old kernel keeps the old bugs.")
    nr = (h.get("needrestart") or {}).get("services") or []
    if nr:
        msgs.append(f"{len(nr)} service{'s still run' if len(nr) != 1 else ' still runs'} old libraries "
                    f"({', '.join(nr[:4])}{' …' if len(nr) > 4 else ''}). A reboot clears that.")
    if other:
        bump("info")
        msgs.append(f"{other} regular update{'s' if other != 1 else ''}.")
    if h.get("held"):
        msgs.append(f"Held back on purpose (apt-mark hold): {', '.join(h['held'][:6])}. "
                    "The upgrade leaves those alone.")
    if h.get("refresh_failed"):
        msgs.append("Couldn't refresh package lists (needs root or sudo), so this is only as fresh as "
                    "the host's own apt timer.")
    if level == "ok" and not msgs:
        msgs.append("Up to date. Nothing to see here, move along.")
    return {"level": level, "messages": msgs}


# ---- Swarm layout: which services blip, which go dark, per host

def _parse_swarm(out):
    sect, nodes, services, tasks = None, [], [], []
    for line in out.splitlines():
        if line.startswith("### "):
            sect = line[4:].strip()
            continue
        p = line.split("|")
        try:
            if sect == "nodes" and len(p) >= 6:
                ms = json.loads(p[5] or "null") or {}
                nodes.append({"id": p[0], "hostname": p[1], "addr": p[2], "role": p[3],
                              "labels": json.loads(p[4] or "null") or {},
                              "mgr_addr": (ms.get("Addr") or "").rsplit(":", 1)[0]})
            elif sect == "services" and len(p) >= 3:
                mode = json.loads(p[1] or "null") or {}
                placement = json.loads(p[2] or "null") or {}
                if "Replicated" in mode:
                    kind, want = "replicated", int((mode["Replicated"] or {}).get("Replicas") or 0)
                elif "Global" in mode:
                    kind, want = "global", None
                else:
                    kind, want = "job", 0
                services.append({"name": p[0], "mode": kind, "replicas": want,
                                 "constraints": placement.get("Constraints") or [],
                                 "max_per_node": placement.get("MaxReplicas") or 0})
            elif sect == "tasks" and len(p) >= 3:
                tasks.append({"node": p[0], "task": p[1], "state": p[2]})
        except ValueError:
            continue
    return nodes, services, tasks


_CONSTRAINT_RE = re.compile(r"^\s*([\w.\-]+)\s*(==|!=)\s*(.+?)\s*$")


def _node_matches(node, constraints):
    for c in constraints:
        m = _CONSTRAINT_RE.match(c)
        if not m:
            continue
        key, op, val = m.groups()
        if key == "node.id":
            have = node["id"]
        elif key == "node.hostname":
            have = node["hostname"]
        elif key == "node.role":
            have = node["role"]
        elif key.startswith("node.labels."):
            have = node["labels"].get(key[len("node.labels."):])
        else:
            continue        # engine labels, platform: assume every node qualifies
        if (have == val) != (op == "=="):
            return False
    return True


def _host_for_node(node, hosts):
    for h in hosts:
        if node["addr"] == h["ip"] or node["mgr_addr"] == h["ip"] \
                or node["hostname"].lower() == h["name"].lower():
            return h["id"]
    return None


def swarm_impact(out, hosts):
    """-> {hid: {"node": hostname, "dark": [...], "blip": [...], "squeezed": [...]}}
    dark     = can only run on this host: down while it's in maintenance
    blip     = single replica running here: restarts once on another node (seconds)
    squeezed = max-per-node caps mean not every replica fits on the remaining nodes"""
    nodes, services, tasks = _parse_swarm(out)
    by_host = {}
    for n in nodes:
        hid = _host_for_node(n, hosts)
        if hid is not None:
            by_host[hid] = n
    impact = {hid: {"node": n["hostname"], "dark": [], "blip": [], "squeezed": []}
              for hid, n in by_host.items()}
    running = {}
    for t in tasks:
        if not t["state"].lower().startswith("running"):
            continue
        svc = t["task"].rsplit(".", 1)[0]
        running.setdefault(t["node"], set()).add(svc)
    for s in services:
        if s["mode"] == "job" or s["replicas"] == 0:
            continue
        eligible = [n for n in nodes if _node_matches(n, s["constraints"])]
        for hid, n in by_host.items():
            here = s["name"] in running.get(n["hostname"], set())
            others = [e for e in eligible if e["id"] != n["id"]]
            if s["mode"] == "global":
                continue    # its other copies keep running
            if here and not others:
                impact[hid]["dark"].append(s["name"])
            elif here and s["replicas"] == 1:
                impact[hid]["blip"].append(s["name"])
            elif here and s["max_per_node"] and s["max_per_node"] * len(others) < s["replicas"]:
                impact[hid]["squeezed"].append(s["name"])
    return impact


def advise_cluster(check, hosts, cfg, status):
    """Cluster-wide notes + blockers the upgrade button would trip over right now."""
    notes, blockers = [], []
    hc = check.get("hosts") or {}
    dockers = {hid: v.get("docker") for hid, v in hc.items() if v.get("docker")}
    glusters = {hid: v.get("gluster") for hid, v in hc.items() if v.get("gluster")}
    if len(set(dockers.values())) > 1:
        notes.append(("warn", "Docker versions differ between hosts (" + ", ".join(sorted(set(dockers.values())))
                      + "). Fine for an hour, weird for a month. A rolling upgrade evens them out."))
    if len(set(glusters.values())) > 1:
        notes.append(("warn", "GlusterFS versions differ between hosts (" + ", ".join(sorted(set(glusters.values())))
                      + "). Finish the rolling upgrade so every brick speaks the same dialect."))
    names = {h["id"]: h["name"] for h in hosts}
    for hid, imp in (check.get("impact") or {}).items():
        hid = int(hid)
        if imp.get("dark"):
            notes.append(("warn", f"{', '.join(imp['dark'])} can only run on {names.get(hid, hid)}: "
                          "down while that host upgrades. Give it another place to run (or move its "
                          "label) first if that matters."))
    blip = sorted({s for imp in (check.get("impact") or {}).values() for s in imp.get("blip", [])})
    if blip:
        notes.append(("info", f"Single-replica services restart once on another node when their host drains "
                      f"(a few seconds each): {', '.join(blip)}. Anything with 2+ replicas doesn't blink."))

    errors = upgrade_errors(hosts, cfg)
    blockers += errors
    if status:
        summ = monitor.summarize(status, hosts, cfg)
        nodes = (status.get("swarm") or {}).get("nodes") or []
        for n in nodes:
            if n.get("Status") != "Ready":
                blockers.append(f"Swarm node {n.get('Hostname')} is {n.get('Status')}.")
            elif n.get("Availability") not in (None, "", "Active"):
                blockers.append(f"Swarm node {n.get('Hostname')} is {n.get('Availability')} "
                                "(someone's already doing maintenance there).")
            if n.get("ManagerStatus") == "Unreachable":
                blockers.append(f"Manager {n.get('Hostname')} is unreachable.")
        if cfg["gluster"]["enabled"]:
            gl = status.get("gluster") or {}
            if gl.get("heal_pending"):
                blockers.append(f"Gluster has {gl['heal_pending']} entries waiting to heal.")
            if summ.get("gluster") == "down":
                blockers.append("Gluster bricks aren't reporting in.")
            for vol, bricks in (gl.get("volstatus") or {}).items():
                off = [b["brick"] for b in bricks if not b["online"]]
                if off:
                    blockers.append(f"{vol}: brick{'s' if len(off) > 1 else ''} offline: {', '.join(off)}.")
            for v in gl.get("volumes") or []:
                if v["name"] in monitor.volumes_to_watch(cfg) and v.get("type") == "Distribute":
                    blockers.append(f"{v['name']} is a plain distributed volume: taking any brick host "
                                    "down hides files. Rolling upgrades need replica 3 or an arbiter.")
    return notes, blockers


# ---- running a check

_checking = set()
_check_lock = threading.Lock()


def is_checking(cid):
    return cid in _checking


def _priv(s, cmd, timeout):
    code, out, err = s.run(cmd, timeout=timeout)
    if code != 0 and not s.use_sudo and s.user != "root":
        code, out, err = s.run(f"sudo -n bash -c {shlex.quote(cmd)}", timeout=timeout, sudo=False)
    return code, out, err


def collect(client, hosts, cfg, secret, refresh=True, pin_cb=None):
    def one(h):
        try:
            with ssh.open_for(client, h, secret, timeout=8) as s:
                if s.new_host_key and pin_cb:
                    pin_cb(h["id"], s.new_host_key)
                failed = False
                if refresh:
                    code, _, _ = _priv(s, REFRESH_CMD, 330)
                    failed = code != 0
                _, out, _ = s.run(CHECK_CMD, timeout=120)
                r = parse_check(out)
                r["refresh_failed"] = failed
                _, nout, _ = _priv(s, NEEDRESTART_CMD, 90)
                r["needrestart"] = parse_needrestart(nout)
                r["reboot"] = reboot_needed(r)
                r["security"] = sum(1 for u in r["updates"] if u["security"])
                if h["role"] == "manager":
                    _, sw, _ = s.run(SWARM_CMD, timeout=60)
                    r["_swarm"] = sw
                return h, r
        except Exception as e:  # noqa: BLE001
            return h, {"error": f"{type(e).__name__}: {e}"[:200]}

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(one, hosts))
    data = {"ts": time.time(), "hosts": {}, "impact": {}}
    for h, r in results:
        sw = r.pop("_swarm", None)
        if sw and "### nodes" in sw and not data["impact"]:
            data["impact"] = swarm_impact(sw, hosts)
        data["hosts"][h["id"]] = r
    return data


def save(conn, cid, data):
    conn.execute("INSERT INTO update_checks (client_id, checked_at, data_json) VALUES (?, ?, ?) "
                 "ON CONFLICT(client_id) DO UPDATE SET checked_at=excluded.checked_at, "
                 "data_json=excluded.data_json",
                 (cid, time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(data["ts"])), json.dumps(data)))
    conn.commit()


def load(conn, cid):
    row = conn.execute("SELECT data_json FROM update_checks WHERE client_id=?", (cid,)).fetchone()
    if not row:
        return None
    try:
        data = json.loads(row["data_json"])
    except ValueError:
        return None
    data["hosts"] = {int(k): v for k, v in (data.get("hosts") or {}).items()}
    data["impact"] = {int(k): v for k, v in (data.get("impact") or {}).items()}
    return data


def check_client(db_path, cid, refresh=True):
    with _check_lock:
        if cid in _checking:
            return False
        _checking.add(cid)
    conn = db.connect(db_path)
    try:
        client = conn.execute("SELECT * FROM clients WHERE id=?", (cid,)).fetchone()
        if client is None or not client["ssh_secret_enc"]:
            return False
        hosts = conn.execute("SELECT * FROM hosts WHERE client_id=? ORDER BY position, id", (cid,)).fetchall()
        if not hosts:
            return False
        cfg = db.client_config(client)
        pins = []
        data = collect(client, hosts, cfg, crypto.decrypt(client["ssh_secret_enc"]), refresh,
                       pin_cb=lambda hid, k: pins.append((k, hid)))
        for k, hid in pins:
            conn.execute("UPDATE hosts SET host_key=? WHERE id=? AND host_key=''", (k, hid))
        save(conn, cid, data)
        return True
    finally:
        conn.close()
        with _check_lock:
            _checking.discard(cid)


def start_check(db_path, cid, refresh=True):
    if is_checking(cid):
        return False
    threading.Thread(target=check_client, args=(db_path, cid, refresh), daemon=True).start()
    return True


def start_checker(db_path, hours):
    """Re-check every client every few hours so the Updates tab is never ancient."""
    if hours <= 0:
        return None

    def loop():
        time.sleep(120)
        while True:
            try:
                conn = db.connect(db_path)
                rows = conn.execute("SELECT c.id, u.checked_at FROM clients c "
                                    "LEFT JOIN update_checks u ON u.client_id = c.id").fetchall()
                conn.close()
                for r in rows:
                    age = None
                    if r["checked_at"]:
                        age = time.time() - calendar.timegm(time.strptime(r["checked_at"], "%Y-%m-%d %H:%M:%S"))
                    if age is None or age > hours * 3600:
                        try:
                            check_client(db_path, r["id"])
                        except Exception:  # noqa: BLE001
                            pass
            except Exception:  # noqa: BLE001
                pass
            time.sleep(600)

    t = threading.Thread(target=loop, daemon=True, name="update-checker")
    t.start()
    return t


def summary(check):
    """Tiny summary for the client list: (level, text) or None."""
    if not check:
        return None
    hs = [h for h in check["hosts"].values() if not h.get("error")]
    sec = sum(h.get("security", 0) for h in hs)
    upd = sum(len(h.get("updates", [])) for h in hs)
    reb = sum(1 for h in hs if h.get("reboot"))
    if sec:
        return "down", f"{sec} security update{'s' if sec != 1 else ''}"
    if reb or any(_candidate(h, DOCKER_PKGS + GLUSTER_PKGS) for h in hs):
        return "warn", f"{upd} update{'s' if upd != 1 else ''}" + (f", {reb} reboot{'s' if reb != 1 else ''}" if reb else "")
    if upd:
        return "warn", f"{upd} update{'s' if upd != 1 else ''}"
    return "ok", "up to date"


# ---------------------------------------------------------------------------- rolling upgrade

def upgrade_errors(hosts, cfg):
    from .builder import LOCKED_MSG, validate

    errs = []
    opts = options(cfg)
    vcfg = dict(cfg)
    if cfg.get("build_locked") and opts["unlocked"]:
        vcfg["build_locked"] = False
    for e in validate(hosts, vcfg):
        errs.append("Imported cluster: upgrades are locked. Unlock them below (builds stay locked)."
                    if e == LOCKED_MSG else e)
    managers = [h for h in hosts if h["role"] == "manager"]
    if 0 < len(managers) < 3:
        errs.append(f"Only {len(managers)} manager{'s' if len(managers) != 1 else ''}: taking one down "
                    "for maintenance could lose Raft quorum. Rolling upgrades need 3 or 5 managers.")
    g = cfg["gluster"]
    if g["enabled"] and not g.get("monitor_volumes"):
        if g["type"] == "distributed":
            errs.append("Gluster volume is plain distributed: any brick host down hides files. "
                        "Zero-downtime upgrades need replica 3 (or replica 2 + arbiter).")
        elif g["type"] == "replica" and g["replica"] < 3 and not g.get("arbiter"):
            errs.append("Gluster replica 2 without an arbiter loses write quorum when one brick host is down.")
    return errs


def order_hosts(hosts, status, only=None):
    """Hosts without a VIP first (in their normal order), VIP holders last, most VIPs very last.
    Then a VIP moves at most once per holder, at the very end."""
    held = {}
    for _vip, holder in ((status or {}).get("vips") or {}).items():
        if holder:
            held[holder] = held.get(holder, 0) + 1
    picked = [h for h in hosts if not only or h["id"] in only]
    return sorted(picked, key=lambda h: held.get(h["name"], 0))


# Shell pieces --------------------------------------------------------------------------------

GATE = 'case "__ST__" in *work:no*) exit 0;; esac; exit 1'
GATE_RESUME = 'case "__ST__" in *work:no*|*mark:yes*) exit 0;; esac; exit 1'

KERNEL_CHECK = ('newest=$(ls /boot/vmlinuz-* 2>/dev/null | sed "s|^/boot/vmlinuz-||" | sort -V | tail -1); '
                '[ -n "$newest" ] && [ "$newest" != "$(uname -r)" ]')

NODE_ID = r'''id=$(docker info --format '{{.Swarm.NodeID}}' 2>/dev/null)
[ -n "$id" ] || { echo "this host isn't in a swarm (or docker is down)" >&2; exit 1; }
echo "$id"'''

STATE = r'''export LC_ALL=C DEBIAN_FRONTEND=noninteractive
MARK=__MARK__
m=no; [ -d "$MARK" ] && m=yes
n=0
if command -v apt-get >/dev/null 2>&1; then
  timeout 300 apt-get -qq -o DPkg::Lock::Timeout=120 update >/dev/null 2>&1 || true
  n=$(apt-get -s -o Debug::NoLocking=1 --with-new-pkgs upgrade 2>/dev/null | grep -c '^Inst ' || true)
elif command -v dnf >/dev/null 2>&1; then
  dnf -q makecache >/dev/null 2>&1 || true
  n=$(dnf -q check-update 2>/dev/null | awk 'NF==3 && $1 ~ /\./' | wc -l)
fi
r=no
[ -f /var/run/reboot-required ] && r=yes
__KERNEL__ && r=yes
if command -v needs-restarting >/dev/null 2>&1; then needs-restarting -r >/dev/null 2>&1 || r=yes; fi
w=no
if [ "$n" -gt 0 ] || [ "$r" = yes ] || [ "$m" = yes ]; then w=yes; fi
if [ "__POLICY__" = always ] && [ "$n" -gt 0 ]; then r=yes; fi
echo "work:$w mark:$m pkgs:$n reboot:$r"'''

SWARM_PREFLIGHT = r'''ME=__NODE__
ours=no; case "__ST__" in *mark:yes*) ours=yes;; esac
managers=0; reach=0; me_reach=0; problems=""; self="$ME"
for id in $(docker node ls -q); do
  line=$(docker node inspect "$id" --format '{{.ID}}|{{.Description.Hostname}}|{{.Status.State}}|{{.Spec.Availability}}|{{json .ManagerStatus}}') || { problems="$problems; can't inspect node $id"; continue; }
  IFS='|' read -r nid host state avail ms <<< "$line"
  if [ "$nid" = "$ME" ]; then
    self="$host"
    if [ "$avail" != active ] && [ "$ours" = no ]; then problems="$problems; $host is already $avail and not by us (activate it or leave it be)"; fi
    if [ "$ours" = no ] && [ "$state" != ready ]; then problems="$problems; $host is $state"; fi
  else
    [ "$state" = ready ] || problems="$problems; node $host is $state"
    [ "$avail" = active ] || problems="$problems; node $host is $avail (one host in maintenance at a time)"
  fi
  case "$ms" in
    *Reachability*)
      managers=$((managers + 1))
      case "$ms" in
        *'"Reachability":"reachable"'*) reach=$((reach + 1)); [ "$nid" = "$ME" ] && me_reach=1;;
        *) if [ "$nid" != "$ME" ] || [ "$ours" = no ]; then problems="$problems; manager $host is unreachable"; fi;;
      esac;;
  esac
done
[ "$managers" -ge 3 ] || problems="$problems; only $managers manager(s): one down could cost Raft quorum"
left=$((reach - me_reach))
[ $((left * 2)) -gt "$managers" ] || problems="$problems; with $self down only $left of $managers managers would be left: no quorum"
if [ -n "$problems" ]; then
  echo "Not touching $self. Problems:"
  echo "$problems" | tr ';' '\n' | sed '/^ *$/d; s/^ */  - /'
  exit 1
fi
echo "Swarm is happy: $reach/$managers managers reachable, every other node Ready and Active. $self can go."'''

GLUSTER_HEALTH = r'''VOLS=__VOLS__
gl_check() {
  problems=""; splitbrain=""
  gluster peer status 2>/dev/null | grep -q 'Disconnected' && problems="$problems; a Gluster peer is disconnected"
  for v in $VOLS; do
    info=$(timeout 30 gluster volume info "$v" 2>/dev/null) || continue
    echo "$info" | grep -q '^Status: Started' || continue
    typ=$(echo "$info" | awk -F': ' '/^Type:/ {print $2}')
    nb=$(echo "$info" | awk -F': ' '/^Number of Bricks:/ {print $2}')
    case "$typ" in Distribute) problems="$problems; $v is plain distributed: a host down hides files";; esac
    case "$nb" in *" x 2 = "*) problems="$problems; $v is replica 2 without arbiter: no write quorum with a host down";; esac
    want=$(echo "$info" | grep -cE '^Brick[0-9]+:')
    up=$(timeout 30 gluster volume status "$v" --xml 2>/dev/null | awk '/<path>\// {b=1} /<path>[^\/]/ {b=0} /<status>/ { if (b && $0 ~ /<status>1</) n++; b=0 } END {print n+0}')
    [ "$up" = "$want" ] || problems="$problems; $v has $up of $want bricks online"
    heal=$(timeout 120 gluster volume heal "$v" info 2>/dev/null | awk -F: '/^Number of entries:/ { if ($2+0 > 0) s += $2 } END {print s+0}')
    [ "$heal" = 0 ] || problems="$problems; $v has $heal entries waiting to heal"
    sb=$(timeout 120 gluster volume heal "$v" info split-brain 2>/dev/null | awk -F: '/^Number of entries in split-brain:/ { s += $2 } END {print s+0}')
    [ "$sb" = 0 ] || splitbrain="$splitbrain; $v has $sb files in split-brain"
  done
}
'''

GLUSTER_PREFLIGHT = GLUSTER_HEALTH + r'''gl_check
problems="$problems$splitbrain"
if [ -n "$problems" ]; then
  echo "Gluster isn't ready to lose a brick host. Problems:"
  echo "$problems" | tr ';' '\n' | sed '/^ *$/d; s/^ */  - /'
  exit 1
fi
echo "Gluster is happy: peers connected, every brick online, nothing waiting to heal."'''

GLUSTER_POST = GLUSTER_HEALTH + r'''end=$(( $(date +%s) + __HEAL_TIMEOUT__ ))
last=""
while :; do
  gl_check
  if [ -n "$splitbrain" ]; then
    echo "Split-brain after the upgrade:$splitbrain"; echo "Fix those files by hand (gluster volume heal <vol> info split-brain). The node stays drained."
    exit 1
  fi
  [ -z "$problems" ] && { echo "Gluster is whole again: every brick online, heals done."; exit 0; }
  [ "$(date +%s)" -ge "$end" ] && { echo "Still not healthy after __HEAL_TIMEOUT__ s:$problems"; echo "The node stays drained (safe). Re-run the upgrade once heals finish; done hosts are skipped."; exit 1; }
  [ "$problems" != "$last" ] && echo "waiting:$problems"
  last="$problems"
  for v in $VOLS; do timeout 30 gluster volume heal "$v" >/dev/null 2>&1; done
  sleep 20
done'''

MARK_STEP = r'''MARK=__MARK__
mkdir -p "$MARK"
[ -f "$MARK/start-boot" ] || cat /proc/sys/kernel/random/boot_id > "$MARK/start-boot"
if [ ! -f "$MARK/mounts" ]; then
  : > "$MARK/mounts"
  for mp in __MOUNTS__; do mountpoint -q "$mp" && echo "$mp" >> "$MARK/mounts"; done
fi
date -u +%FT%TZ > "$MARK/started"
echo "maintenance marker set ($MARK); healthy Gluster mounts noted: $(tr '\n' ' ' < "$MARK/mounts")"'''

DRAIN = r'''NODE=__NODE__
CONVERGE=__CONVERGE__
docker node update --availability drain "$NODE" >/dev/null || exit 1
echo "drained; waiting for its tasks to start elsewhere"
n=1
for i in $(seq 120); do
  n=$(docker node ps "$NODE" --format '{{.CurrentState}}' 2>/dev/null | grep -c '^Running' || true)
  [ "$n" = 0 ] && break
  sleep 5
done
[ "$n" = 0 ] || { echo "still $n tasks running on the node after 10 minutes"; exit 1; }
end=$(( $(date +%s) + CONVERGE ))
while :; do
  pending=""; stuck=""
  while read -r name mode rep; do
    case "$mode" in *job*) continue;; esac
    cur=${rep%%/*}; want=${rep#*/}; want=${want%% *}
    [ "$cur" = "$want" ] && continue
    if docker service ps "$name" --filter desired-state=running --format '{{.Error}}' 2>/dev/null | grep -qi 'no suitable node'; then
      stuck="$stuck $name"
    else
      pending="$pending $name"
    fi
  done < <(docker service ls --format '{{.Name}} {{.Mode}} {{.Replicas}}')
  [ -z "$pending" ] && break
  if [ "$(date +%s)" -ge "$end" ]; then
    echo "still starting after $CONVERGE s:$pending"
    echo "The node stays drained (safe: nothing runs there). Look at: docker service ps <service>"
    exit 1
  fi
  sleep 5
done
[ -n "$stuck" ] && echo "HEADS-UP: these can only run on this host and are down until it's back:$stuck"
echo "every other service is running on the remaining nodes"'''

VIP_HANDOFF = r'''MARK=__MARK__
VIPS=__VIPS__
if systemctl is-active -q keepalived; then
  touch "$MARK/keepalived-was-running"
  systemctl stop keepalived
  echo "stopped keepalived here so its VIPs move to a healthy node"
fi
held=""
for i in $(seq 30); do
  held=""
  for v in $VIPS; do ip -4 -o addr show | grep -q " $v/" && held="$held $v"; done
  [ -z "$held" ] && break
  sleep 1
done
if [ -n "$held" ]; then
  echo "still holding$held after 30 s; starting keepalived again"
  [ -f "$MARK/keepalived-was-running" ] && systemctl start keepalived
  exit 1
fi
command -v ping >/dev/null 2>&1 || { echo "no ping here, can't double-check the VIPs moved (they left this host)"; exit 0; }
for v in $VIPS; do
  ok=0
  for i in $(seq 20); do ping -c1 -W1 "$v" >/dev/null 2>&1 && { ok=1; break; }; sleep 1; done
  if [ "$ok" != 1 ]; then
    echo "$v isn't answering from any other node; giving it back"
    [ -f "$MARK/keepalived-was-running" ] && systemctl start keepalived
    exit 1
  fi
  echo "$v answers from another node"
done'''

UPGRADE = r'''MARK=__MARK__
export LC_ALL=C DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l NEEDRESTART_SUSPEND=1 APT_LISTCHANGES_FRONTEND=none UCF_FORCE_CONFFOLD=1
if systemctl is-active -q swarm-selfheal.timer 2>/dev/null; then
  systemctl stop swarm-selfheal.timer && touch "$MARK/selfheal-was-running" && echo "paused swarm-selfheal while packages change"
fi
mkdir -p /etc/needrestart/conf.d
printf %s __NRCONF__ > /etc/needrestart/conf.d/50-swarm-builder.conf
if command -v apt-get >/dev/null 2>&1; then
  before=$(dpkg-query -W -f='${Package}=${Version}\n' 'glusterfs*' 2>/dev/null | sort)
  apt-get -q -o DPkg::Lock::Timeout=300 update >/dev/null || { echo "apt-get update failed"; exit 1; }
  apt-get -y -q -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold --with-new-pkgs upgrade || { echo "apt-get upgrade failed"; exit 1; }
  after=$(dpkg-query -W -f='${Package}=${Version}\n' 'glusterfs*' 2>/dev/null | sort)
elif command -v dnf >/dev/null 2>&1; then
  before=$(rpm -qa 'glusterfs*' | sort)
  dnf -y -q upgrade || { echo "dnf upgrade failed"; exit 1; }
  after=$(rpm -qa 'glusterfs*' | sort)
else
  echo "no apt-get or dnf here; don't know how to upgrade this one"; exit 1
fi
if [ "$before" != "$after" ]; then
  echo "Gluster packages changed: rebooting so bricks and mounts restart on the new version"
  echo gluster > "$MARK/reboot-reason"
fi
for i in $(seq 60); do systemctl is-active -q docker && break; sleep 2; done
if command -v needrestart >/dev/null 2>&1; then
  needrestart -b -r l 2>/dev/null | grep -E '^NEEDRESTART-(SVC|KSTA)' | head -20
fi
echo "packages upgraded"'''

REBOOT = r'''MARK=__MARK__
now=$(cat /proc/sys/kernel/random/boot_id)
if [ -f "$MARK/reboot-from" ] && [ "$(cat "$MARK/reboot-from")" != "$now" ]; then
  rm -f "$MARK/reboot-from" "$MARK/reboot-reason"
  echo "already rebooted for this upgrade"
  exit 0
fi
need=""
[ -f /var/run/reboot-required ] && need="$need reboot-required"
__KERNEL__ && need="$need new-kernel"
[ -f "$MARK/reboot-reason" ] && need="$need gluster-upgraded"
if command -v needs-restarting >/dev/null 2>&1; then needs-restarting -r >/dev/null 2>&1 || need="$need needs-restarting"; fi
if [ "__POLICY__" = always ] && [ "$now" = "$(cat "$MARK/start-boot" 2>/dev/null)" ]; then need="$need policy:always"; fi
if [ -z "$need" ]; then echo "no reboot needed"; exit 0; fi
echo "$now" > "$MARK/reboot-from"
sync
echo "BOOTID $now"
echo "rebooting:$need"
systemd-run --on-active=5 --description='Swarm Builder rolling upgrade reboot' "$(command -v systemctl)" reboot >/dev/null 2>&1 \
  || { nohup sh -c 'sleep 5; systemctl reboot' >/dev/null 2>&1 & }
echo REBOOTING'''

BRING_BACK = r'''MARK=__MARK__
BRICK_HOST=__BRICK__
for i in $(seq 60); do systemctl is-active -q docker && break; sleep 5; done
if ! systemctl is-active -q docker; then systemctl start docker; sleep 5; fi
systemctl is-active -q docker || { echo "docker won't start"; exit 1; }
echo "docker is up"
if [ "$BRICK_HOST" = 1 ]; then
  for i in $(seq 36); do systemctl is-active -q glusterd && break; sleep 5; done
  systemctl is-active -q glusterd || { echo "glusterd won't start"; exit 1; }
  echo "glusterd is up"
fi
healthy() { mountpoint -q "$1" && timeout 10 stat -t "$1" >/dev/null 2>&1; }
for mp in $(cat "$MARK/mounts" 2>/dev/null); do
  for i in $(seq 24); do healthy "$mp" && break; sleep 5; done
  if ! healthy "$mp" && grep -qE "[[:space:]]$mp[[:space:]]+glusterfs[[:space:]]" /etc/fstab; then
    unit=$(systemd-escape -p --suffix=mount "$mp")
    echo "$mp isn't back yet: systemctl restart $unit (systemd owns it, never a hand mount)"
    umount -l "$mp" 2>/dev/null; systemctl reset-failed "$unit" 2>/dev/null; systemctl restart "$unit"
    for i in $(seq 12); do healthy "$mp" && break; sleep 5; done
  fi
  if healthy "$mp"; then echo "$mp is mounted and answering"; else echo "$mp is still dead"; exit 1; fi
done
for i in $(seq 60); do
  [ "$(docker info --format '{{.Swarm.LocalNodeState}}' 2>/dev/null)" = active ] && break
  sleep 5
done
echo "swarm state here: $(docker info --format '{{.Swarm.LocalNodeState}}' 2>/dev/null)"'''

NODE_READY = r'''NODE=__NODE__
st=""
for i in $(seq 60); do
  st=$(docker node inspect "$NODE" --format '{{.Status.State}}|{{json .ManagerStatus}}' 2>/dev/null)
  state=${st%%|*}; ms=${st#*|}
  if [ "$state" = ready ]; then
    if [ "$ms" = null ] || echo "$ms" | grep -q '"Reachability":"reachable"'; then echo "node is Ready"; exit 0; fi
  fi
  sleep 5
done
echo "node didn't report Ready within 5 minutes ($st)"; exit 1'''

ACTIVATE = 'docker node update --availability active __NODE__ >/dev/null && echo "back in service: Swarm can schedule here again"'

RESTORE = r'''MARK=__MARK__
if [ -f "$MARK/keepalived-was-running" ] && ! systemctl is-active -q keepalived; then
  systemctl start keepalived && echo "keepalived started again"
fi
if [ -f "$MARK/selfheal-was-running" ] || systemctl is-enabled -q swarm-selfheal.timer 2>/dev/null; then
  systemctl start swarm-selfheal.timer 2>/dev/null && echo "self-heal watchdog back on duty"
fi
rm -rf "$MARK"
echo "maintenance over for this host"'''

OPVERSION = r'''cur=$(gluster volume get all cluster.op-version 2>/dev/null | awk '/cluster.op-version/ {print $2}')
max=$(gluster volume get all cluster.max-op-version 2>/dev/null | awk '/cluster.max-op-version/ {print $2}')
echo "Gluster op-version $cur (highest supported by every node: $max)"
if [ -n "$max" ] && [ "$cur" != "$max" ]; then
  echo "Once every Gluster node runs the new version you can raise it by hand:"
  echo "  gluster volume set all cluster.op-version $max"
  echo "That's a one-way door, so the upgrade never does it for you."
fi
gluster --version | head -1'''


def _fill(tpl, **kw):
    out = tpl
    for k, v in kw.items():
        out = out.replace(f"__{k.upper()}__", str(v))
    return out


def upgrade_plan(hosts, cfg, status=None):
    from .builder import PlanError, Step, _h
    from .selfheal import NEEDRESTART_CONF

    errors = upgrade_errors(hosts, cfg)
    if errors:
        raise PlanError(errors)
    q = shlex.quote
    opts = options(cfg)
    policy = "always" if opts["reboot"] == "always" else "needed"
    g = cfg["gluster"]
    gl_on = bool(g["enabled"])
    vols = " ".join(monitor.volumes_to_watch(cfg)) if gl_on else ""
    mounts = " ".join(q(m) for m in monitor.mount_points(cfg)) if gl_on else ""
    vips = " ".join(monitor.vip_list(cfg))
    converge = max(60, int(opts["converge_timeout"]))
    heal_to = max(300, int(opts["heal_timeout"]))
    managers = [h for h in hosts if h["role"] == "manager"]
    bricks = [h for h in hosts if h["gluster"]]
    only = set(int(i) for i in opts["only_hosts"] or [])
    ordered = order_hosts(hosts, status, only)
    if not ordered:
        raise PlanError(["None of the picked hosts exist any more. Pick again."])

    steps = []
    for h in ordered:
        H = _h(h)
        name = h["name"]
        M = _h(next(m for m in managers if m["id"] != h["id"]))
        other_brick = next((b for b in bricks if b["id"] != h["id"]), None)
        st, node = f"{{st_{h['id']}}}", f"{{node_{h['id']}}}"
        gate = _fill(GATE, st=st)
        gate_resume = _fill(GATE_RESUME, st=st)
        common = dict(mark=MARK, st=st, node=node)

        steps.append(Step(f"{name}: which Swarm node is this", H, NODE_ID, capture=f"node_{h['id']}", timeout=60))
        steps.append(Step(f"{name}: refresh package lists, see what it needs", H,
                          _fill(STATE, kernel=KERNEL_CHECK, policy=policy, **common),
                          capture=f"st_{h['id']}", timeout=420))
        steps.append(Step(f"{name}: Swarm preflight (quorum, every other node Ready)", M,
                          _fill(SWARM_PREFLIGHT, **common), skip_if=gate, timeout=120,
                          skip_msg="nothing to do on this host, skipped"))
        if gl_on and other_brick:
            steps.append(Step(f"{name}: Gluster preflight (bricks, heals, split-brain)", _h(other_brick),
                              _fill(GLUSTER_PREFLIGHT, vols=q(vols)), skip_if=gate_resume, timeout=600,
                              skip_msg="skipped (nothing to do, or resuming this host's maintenance)"))
        steps.append(Step(f"{name}: set maintenance marker", H, _fill(MARK_STEP, mounts=mounts, **common),
                          skip_if=gate, timeout=60, skip_msg="nothing to do, skipped"))
        steps.append(Step(f"{name}: drain, wait for its services to run elsewhere", M,
                          _fill(DRAIN, converge=converge, **common), skip_if=gate,
                          timeout=converge + 720, skip_msg="nothing to do, skipped"))
        if vips:
            steps.append(Step(f"{name}: hand its VIPs to another node", H,
                              _fill(VIP_HANDOFF, vips=q(vips), **common), skip_if=gate, timeout=120,
                              skip_msg="nothing to do, skipped"))
        steps.append(Step(f"{name}: install updates (needrestart list-only)", H,
                          _fill(UPGRADE, nrconf=q(NEEDRESTART_CONF), **common), skip_if=gate,
                          timeout=3600, skip_msg="nothing to do, skipped"))
        steps.append(Step(f"{name}: reboot if needed", H,
                          _fill(REBOOT, kernel=KERNEL_CHECK, policy=policy, **common),
                          skip_if=gate, timeout=120, reboot_wait=True, skip_msg="nothing to do, skipped"))
        steps.append(Step(f"{name}: docker, glusterd and mounts back", H,
                          _fill(BRING_BACK, brick=1 if (gl_on and h["gluster"]) else 0, **common),
                          skip_if=gate, timeout=900, skip_msg="nothing to do, skipped"))
        steps.append(Step(f"{name}: wait for the node to be Ready", M, _fill(NODE_READY, **common),
                          skip_if=gate, timeout=420, skip_msg="nothing to do, skipped"))
        if gl_on and bricks:
            gh = H if h["gluster"] else _h(other_brick)
            steps.append(Step(f"{name}: wait for bricks online and heals done", gh,
                              _fill(GLUSTER_POST, vols=q(vols), heal_timeout=heal_to), skip_if=gate,
                              timeout=heal_to + 600, skip_msg="nothing to do, skipped"))
        steps.append(Step(f"{name}: back in service (active)", M, _fill(ACTIVATE, **common),
                          skip_if=gate, timeout=60, skip_msg="nothing to do, skipped"))
        steps.append(Step(f"{name}: keepalived + self-heal back, clear marker", H, _fill(RESTORE, **common),
                          skip_if=gate, timeout=120, skip_msg="nothing to do, skipped"))

    steps.append(Step("Cluster after the rolling upgrade", _h(managers[0]),
                      "docker node ls; echo; docker node ls -q | xargs -r docker node inspect "
                      "--format '{{.Description.Hostname}}: engine {{.Description.Engine.EngineVersion}}'",
                      timeout=60))
    if gl_on and bricks:
        steps.append(Step("Gluster op-version check", _h(bricks[0]), OPVERSION, timeout=60))
    return steps
