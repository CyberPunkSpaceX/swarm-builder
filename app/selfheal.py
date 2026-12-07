"""Self-healing: Gluster mounts owned by systemd, a per-node watchdog timer, and a Repair plan.

Lessons baked in here (learned the hard way on a real cluster):

* A FUSE mount started by plain `mount` from a service or an SSH session lives in *that*
  cgroup. When the service stops (or needrestart restarts it) systemd kills the cgroup and the
  Gluster client dies with it: "Transport endpoint is not connected" a minute later.
  So mounts are fstab entries turned into systemd mount units, and every (re)mount is
  `systemctl restart <unit>.mount`. Never a bare `mount`.
* fstab uses x-systemd.after=glusterd.service on brick hosts (mount waits for the local
  glusterd) but never x-systemd.requires, so restarting glusterd doesn't unmount anything.
* After a remount, containers that started before it still hold the dead FUSE handle.
  The watchdog finds them by start time and has Swarm replace them
  (`docker service update --force` on managers, stop the task on workers).
* needrestart is told to leave glusterd, docker, containerd and keepalived alone.
"""
import hashlib
import shlex

WATCHDOG = "swarm-selfheal"
SCRIPT_PATH = f"/usr/local/sbin/{WATCHDOG}"
STATE_DIR = f"/var/lib/{WATCHDOG}"
ACTIONS_LOG = f"{STATE_DIR}/actions.log"

NEEDRESTART_CONF = """# Installed by Swarm Builder: never auto-restart the storage / swarm plumbing.
# A needrestart restart of the wrong service once took every Gluster mount with it.
$nrconf{override_rc}->{qr(^glusterd)} = 0;
$nrconf{override_rc}->{qr(^glusterfsd)} = 0;
$nrconf{override_rc}->{qr(^docker)} = 0;
$nrconf{override_rc}->{qr(^containerd)} = 0;
$nrconf{override_rc}->{qr(^keepalived)} = 0;
$nrconf{override_rc}->{qr(^swarm-selfheal)} = 0;
"""

SCRIPT_BODY = r'''
TAG=swarm-selfheal
STATE=${SELFHEAL_STATE:-/var/lib/swarm-selfheal}
FSTAB=${SELFHEAL_FSTAB:-/etc/fstab}
mkdir -p "$STATE"
exec 9>"${SELFHEAL_LOCK:-/run/swarm-selfheal.lock}"
flock -n 9 || exit 0
log() { logger -t "$TAG" -- "$*"; echo "$*"; echo "$(date -u +%FT%TZ) $(hostname) $*" >> "$STATE/actions.log"; }
note() { echo "$*"; }
tail -n 500 "$STATE/actions.log" > "$STATE/actions.tmp" 2>/dev/null && mv "$STATE/actions.tmp" "$STATE/actions.log"
FIXED=0

# 1. Docker engine. Swarm can't reschedule anything on a node whose engine is down.
if ! systemctl is-active -q docker; then
  log "docker was not running: starting it"; systemctl start docker && FIXED=1
fi

# 2. glusterd (brick hosts only).
if [ "$BRICK_HOST" = 1 ] && ! systemctl is-active -q glusterd; then
  log "glusterd was not running: restarting it"
  systemctl restart glusterd && sleep 5 && FIXED=1
fi

# 3. Brick processes. glusterd up but a local brick process gone => "volume start force"
#    only respawns missing bricks; running ones are left alone.
if [ "$BRICK_HOST" = 1 ] && systemctl is-active -q glusterd; then
  for vb in $BRICKS; do
    v=${vb%%:*}; b=${vb#*:}
    timeout 20 gluster volume info "$v" 2>/dev/null | grep -q 'Status: Started' || continue
    if ! pgrep -f -- "--brick-name $b( |\$)" >/dev/null; then
      log "brick $b of $v was offline: gluster volume start $v force"
      timeout 60 gluster volume start "$v" force >/dev/null 2>&1 && FIXED=1
    fi
  done
fi

# 4. Mounts. Dead or missing => restart the systemd mount unit (never a hand mount).
healthy() { mountpoint -q "$1" && timeout 10 stat -t "$1" >/dev/null 2>&1; }
for mp in $MOUNTS; do
  grep -qE "[[:space:]]$mp[[:space:]]+glusterfs[[:space:]]" "$FSTAB" || continue
  unit=$(systemd-escape -p --suffix=mount "$mp")
  if ! healthy "$mp"; then
    log "$mp was dead or missing: systemctl restart $unit"
    umount -l "$mp" 2>/dev/null
    systemctl reset-failed "$unit" 2>/dev/null
    systemctl restart "$unit"
    for i in 1 2 3 4 5 6; do healthy "$mp" && break; sleep 5; done
    if healthy "$mp"; then log "$mp is back"; FIXED=1; else log "$mp still dead; will retry next run"; fi
  fi
done

# 5. Containers stuck on an old mount: started before the mount unit last came up.
command -v docker >/dev/null && systemctl is-active -q docker && {
  MANAGER=$(docker info --format '{{.Swarm.ControlAvailable}}' 2>/dev/null)
  DONE=" "
  for mp in $MOUNTS; do
    unit=$(systemd-escape -p --suffix=mount "$mp")
    healthy "$mp" || continue
    since=$(systemctl show -p ActiveEnterTimestamp --value "$unit" 2>/dev/null)
    [ -n "$since" ] || continue
    since=$(date -d "$since" +%s 2>/dev/null) || continue
    for c in $(docker ps -q); do
      line=$(docker inspect -f '{{.State.StartedAt}}|{{index .Config.Labels "com.docker.swarm.service.name"}}|{{.Name}}|{{range .Mounts}}{{.Source}} {{end}}' "$c" 2>/dev/null) || continue
      started=$(date -d "${line%%|*}" +%s 2>/dev/null) || continue
      rest=${line#*|}; svc=${rest%%|*}; rest=${rest#*|}; name=${rest%%|*}; srcs=${rest#*|}
      [ "$started" -lt "$since" ] || continue
      hit=0
      for s in $srcs; do case "$s" in "$mp"|"$mp"/*) hit=1;; esac; done
      [ "$hit" = 1 ] || continue
      if [ -n "$svc" ]; then
        case "$DONE" in *" $svc "*) continue;; esac
        DONE="$DONE$svc "
        if [ "$MANAGER" = true ] && [ "$FORCE_UPDATE" = 1 ]; then
          log "service $svc holds a stale $mp: docker service update --force"
          docker service update --force --detach "$svc" >/dev/null 2>&1 && FIXED=1
        else
          log "task ${name#/} of $svc holds a stale $mp: stopping it so Swarm replaces it"
          docker stop "$c" >/dev/null 2>&1 && FIXED=1
        fi
      else
        log "container ${name#/} holds a stale $mp: restarting it"
        docker restart "$c" >/dev/null 2>&1 && FIXED=1
      fi
    done
  done
}

# 6. Self-heal backlog: nudge an index heal (cheap; the self-heal daemon does the work).
if [ "$HEAL_KICK" = 1 ] && systemctl is-active -q glusterd; then
  for vb in $BRICKS; do
    v=${vb%%:*}
    n=$(timeout 30 gluster volume heal "$v" info 2>/dev/null | awk -F: '/^Number of entries/{s+=$2} END{print s+0}')
    if [ "${n:-0}" -gt 0 ]; then
      note "$v has $n entries waiting to heal: gluster volume heal $v"
      timeout 30 gluster volume heal "$v" >/dev/null 2>&1
    fi
  done
fi

date -u +%FT%TZ > "$STATE/last-run"
[ "$FIXED" = 1 ] || note "all healthy, nothing to fix"
exit 0
'''


def enabled(cfg):
    return bool(cfg.get("self_heal", {}).get("enabled", True))


def _bricks(cfg):
    g = cfg["gluster"]
    if not g["enabled"]:
        return []
    return [(g["volume"], f"{g['brick_root'].rstrip('/')}/{g['volume']}/brick")]


def _mounts(cfg):
    g = cfg["gluster"]
    return [g["mount_point"]] if g["enabled"] else []


def script_for(host, cfg, heal_kick):
    sh = cfg.get("self_heal", {})
    q = shlex.quote
    header = (
        "#!/bin/bash\n"
        "# swarm-selfheal: installed by Swarm Builder. Runs from swarm-selfheal.timer.\n"
        "# Edit the options in Swarm Builder and re-run the build; local edits get overwritten.\n"
        f"BRICK_HOST={1 if host['gluster'] and cfg['gluster']['enabled'] else 0}\n"
        f"BRICKS={q(' '.join(f'{v}:{b}' for v, b in _bricks(cfg)))}\n"
        f"MOUNTS={q(' '.join(_mounts(cfg)))}\n"
        f"FORCE_UPDATE={1 if sh.get('force_update', True) else 0}\n"
        f"HEAL_KICK={1 if heal_kick else 0}\n"
    )
    return header + SCRIPT_BODY.lstrip("\n")


def units(cfg):
    interval = max(30, int(cfg.get("self_heal", {}).get("interval", 60)))
    service = ("[Unit]\nDescription=Swarm Builder self-heal (Gluster mounts, bricks, stale containers)\n"
               "After=network-online.target docker.service\n\n"
               "[Service]\nType=oneshot\n"
               f"ExecStart={SCRIPT_PATH}\nTimeoutStartSec=300\n")
    timer = ("[Unit]\nDescription=Run swarm-selfheal every few seconds\n\n"
             f"[Timer]\nOnBootSec=90\nOnUnitActiveSec={interval}\nAccuracySec=5\n\n"
             "[Install]\nWantedBy=timers.target\n")
    return service, timer


def install_step_args(host, cfg, heal_kick):
    """(cmd, skip_if) to install or refresh the watchdog on one host."""
    q = shlex.quote
    script = script_for(host, cfg, heal_kick)
    service, timer = units(cfg)
    digest = hashlib.sha256((script + service + timer + NEEDRESTART_CONF).encode()).hexdigest()[:16]
    cmd = (f"mkdir -p {STATE_DIR} /etc/needrestart/conf.d"
           f" && printf %s {q(script)} > {SCRIPT_PATH} && chmod 755 {SCRIPT_PATH}"
           f" && printf %s {q(service)} > /etc/systemd/system/{WATCHDOG}.service"
           f" && printf %s {q(timer)} > /etc/systemd/system/{WATCHDOG}.timer"
           f" && printf %s {q(NEEDRESTART_CONF)} > /etc/needrestart/conf.d/50-swarm-builder.conf"
           f" && echo {digest} > {STATE_DIR}/version"
           f" && systemctl daemon-reload && systemctl enable --now {WATCHDOG}.timer")
    skip = (f"[ \"$(cat {STATE_DIR}/version 2>/dev/null)\" = {digest} ] "
            f"&& systemctl is-active -q {WATCHDOG}.timer")
    return cmd, skip


def mount_step_args(host, cfg, src, backups):
    """(cmd, skip_if) that puts the Gluster mount in fstab as a systemd mount unit and makes sure
    the running mount is owned by that unit (an old hand mount gets moved over)."""
    q = shlex.quote
    g = cfg["gluster"]
    mp, vol = g["mount_point"], g["volume"]
    opts = "defaults,_netdev,nofail,x-systemd.after=network-online.target"
    if host["gluster"]:
        opts += ",x-systemd.after=glusterd.service"
    if backups:
        opts += ",backup-volfile-servers=" + ":".join(backups)
    fstab = f"{src}:/{vol} {mp} glusterfs {opts} 0 0"
    unit = f"$(systemd-escape -p --suffix=mount {q(mp)})"
    owned = (f"pid=$(pgrep -f -- 'glusterfs .*[ ]{mp}$' | head -1); "
             f"[ -n \"$pid\" ] && grep -qF \"{unit}\" /proc/$pid/cgroup")
    healthy = f"mountpoint -q {q(mp)} && timeout 10 stat -t {q(mp)} >/dev/null"
    cmd = (f"mkdir -p {q(mp)}"
           f" && sed -i '\\|[[:space:]]{mp}[[:space:]][[:space:]]*glusterfs[[:space:]]|d' /etc/fstab"
           f" && echo {q(fstab)} >> /etc/fstab && systemctl daemon-reload"
           f" && if {healthy} && ({owned}); then echo 'mount already owned by systemd'; else"
           f" umount -l {q(mp)} 2>/dev/null; systemctl reset-failed {unit} 2>/dev/null;"
           f" systemctl restart {unit}; fi"
           f" && for i in $(seq 12); do {healthy} && exit 0; sleep 5; done; exit 1")
    skip = f"grep -qxF {q(fstab)} /etc/fstab && {healthy} && ({owned})"
    return cmd, skip


def repair_plan(hosts, cfg):
    """Steps for the Repair page. Same idea as a build: every step checks first, so a healthy
    cluster runs mostly 'already done' and only broken pieces get touched. Brick hosts go first
    so glusterd and bricks are up before anyone remounts."""
    from .builder import Step, _h

    steps = []
    ordered = sorted(hosts, key=lambda h: 0 if h["gluster"] else 1)
    first_brick = next((h for h in ordered if h["gluster"]), None)
    managers = [h for h in hosts if h["role"] == "manager"]
    for h in ordered:
        kick = first_brick is not None and h["id"] == first_brick["id"]
        cmd, skip = install_step_args(h, cfg, kick)
        steps.append(Step("Install or refresh self-heal watchdog", _h(h), cmd, skip_if=skip))
    for h in ordered:
        steps.append(Step("Run self-heal now", _h(h), SCRIPT_PATH, timeout=420))
    if managers:
        steps.append(Step("Swarm state after repair", _h(managers[0]),
                          "docker node ls; echo; docker service ls; echo; "
                          "echo 'Recent self-heal actions:'; tail -n 15 " + ACTIONS_LOG + " 2>/dev/null || true",
                          timeout=60))
    return steps
