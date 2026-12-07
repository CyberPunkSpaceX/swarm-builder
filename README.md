# Swarm Builder

Builds Docker Swarm clusters over SSH, with GlusterFS, VRRP HA and handy add-ons, then keeps an eye on them.
Multi-client (MSP style): log in, pick a client, see its network map and live swarm / Gluster / host health.

![Dashboard of a demo client](docs/img/12-dashboard.png)

> Every screenshot in this guide uses a made-up client ("Acme Demo Co") on documentation-only IP ranges
> (198.51.100.0/24, 203.0.113.0/24, 192.0.2.0/24). No real hosts were harmed.

## Contents

1. [What it does](#what-it-does)
2. [Install](#1-install)
3. [First login (admin / admin)](#2-first-login-admin--admin)
4. [Add a client](#3-add-a-client) · [Import a swarm you already run](#import-a-swarm-you-already-run)
5. [Hosts and SSH](#4-hosts-and-ssh)
6. [Build a swarm](#5-build-a-swarm)
7. [GlusterFS shared storage](#6-glusterfs-shared-storage)
8. [HA with a floating VIP and add-ons](#7-ha-with-a-floating-vip-and-add-ons)
9. [Dry run, then the real thing](#8-dry-run-then-the-real-thing)
10. [Monitoring](#9-monitoring) · [Self-healing and Repair](#self-healing-and-repair) · [Updates and rolling upgrades](#updates-and-rolling-upgrades)
11. [Account, forgotten password](#10-account-and-forgotten-password)
12. [Security notes](#security-notes) · [Run locally / develop](#run-locally--develop) · [Layout](#layout)

## What it does

- **Clients page**: one card per client with a traffic-light summary.
- **Per-client dashboard**: network map (LAN, VIP holder, managers/workers, Gluster volume links, overlay / macvlan / VRF chips), swarm nodes and services, Gluster bricks, peers and pending heals, host CPU / RAM / disk / uptime / mounts. Polled over SSH every 30 s, or on demand.
- **Build wizard** with a **dry run**: every command is shown per host before anything runs. A real run needs the client name typed in. Steps check whether they're already done, so re-running a half-finished build is safe.
  - Swarm: managers/workers from the host list, Docker install, default address pool.
  - Networks: overlay (optionally encrypted), **macvlan** (swarm-scoped, IP range split per host), **VRFs** (systemd unit per VRF).
  - **GlusterFS**: replica, replica 3 arbiter 1, disperse or distributed, mounted on every host via fstab with backup volfile servers.
  - **HA**: Keepalived **VRRP** VIP on the managers, unicast, optionally following a container (e.g. `npm_app`).
  - Add-ons: Nginx Proxy Manager (MariaDB, Docker secret), Portainer CE + agent, Dozzle, Uptime Kuma.
  - **HA report card** grading quorum, storage redundancy and VIP setup in plain words.

---

## 1. Install

You need one Linux box with Docker. It does **not** have to be part of the swarm you are going to build;
the app only needs SSH access to the target hosts.

### Option A: as a Docker Swarm stack (how production runs)

The image is built by GitHub Actions on every push to `main` → `ghcr.io/cyberpunkspacex/swarm-builder`.

On a swarm manager, once:

```bash
# 1. Two secrets: one encrypts stored SSH keys, one signs login cookies
openssl rand -base64 32 | docker secret create swarmbuilder_master_key -
openssl rand -hex 32    | docker secret create swarmbuilder_flask_secret -

# 2. Grab the stack file from this repo and deploy it
docker stack deploy --with-registry-auth -c deploy/swarm-builder.yml swarm-builder
```

The app listens on **port 8090**. Open `http://<manager-ip>:8090` and go to [First login](#2-first-login-admin--admin).

Things to know:

- The stack sets `COOKIE_SECURE=1`, so **login only works over HTTPS**. Put it behind a reverse proxy
  (e.g. Nginx Proxy Manager) with a certificate. For a quick plain-HTTP test, set `COOKIE_SECURE: "0"`.
- SQLite lives on a local Docker volume (never on Gluster: SQLite + network filesystem = sadness),
  so the service is pinned to one node and **must stay at 1 replica**.
- **Back up the volume and the master key together.** Without the key, stored SSH secrets are unreadable.
- Want to skip `admin / admin` and pre-set the password instead? Create a `swarmbuilder_admin_password`
  secret and uncomment the three `admin_password` lines in `deploy/swarm-builder.yml`.
  That password is used as-is, with no forced change.

### Option B: plain `docker run` (quick try)

```bash
docker run -d --name swarm-builder -p 8090:8000 -v swarmbuilder_data:/data \
  ghcr.io/cyberpunkspacex/swarm-builder:latest
```

Without the secrets the app generates its own keys inside `/data` on first start. Fine for a test,
but then `/data` is the one thing you must not lose.

## 2. First login (admin / admin)

A fresh install has exactly one account: **username `admin`, password `admin`**.

![Login page](docs/img/01-login.png)

The moment you log in, the app locks every other page and sends you here:

![Forced password change on first login](docs/img/02-first-login-change-password.png)

- Pick a password with **12+ characters** and type it twice. `admin`, `administrator`, `password`
  and your old password are refused.
- Until you save it, every page (and the JSON API) bounces back to this screen. Even the menu is hidden.
- After saving, `admin / admin` stops working for good. Store the new one in your password manager.

> Do the first login **before** you expose the app to the internet. Until then, `admin / admin` is a
> password every bot on the planet has on page one of its wordlist.

Upgrading an existing install? Nothing changes for you: an account that already has a password keeps it
and is never forced through this screen.

## 3. Add a client

A *client* is one swarm (one customer, one site, one lab). After the first login the list is empty:

![Empty clients page](docs/img/03-clients-empty.png)

Click **+ New client**, type a name (and notes if you like), and click **Create**. You land on the client's
**Hosts & SSH** page. Once you have a few, the clients page shows a health light per client:

![Clients page with two demo clients](docs/img/04-clients.png)

### Import a swarm you already run

Already have a swarm (built by hand, by a script, by a past version of you at 2 AM)? Don't rebuild it,
import it. On the **Clients** page click **Import existing swarm**, then:

1. Type a **client name** and the IP of **any manager** node.
2. Fill in the **SSH user**, port and the **private key** (or password). Use a key that works on *every* node:
   the monitor logs in to each one, not just the manager you typed.
3. Leave **sudo** off if the user is in the `docker` group. Gluster and keepalived need root to read,
   so only those reads retry with `sudo -n` (the user needs passwordless sudo for that).
4. Click **Discover (read-only)**. The app SSHes to that manager and only *reads*: nodes, roles, IPs, labels,
   services, stacks, overlay/macvlan networks, Gluster peers/volumes/bricks, the FUSE mounts, and the VRRP
   instances and VIPs in `/etc/keepalived/*.conf`. The keepalived password is read past and never stored.
5. Review the preview: untick any node you don't want, read the **Heads up** box (odd things it noticed),
   then click **Save as client**.

You land on the dashboard and the first poll starts right away. Every VIP gets a row showing which node holds it,
and every started Gluster volume and mount is watched, not just one.

An imported client has **builds locked**: the Build tab shows what discovery found but won't run anything,
so nobody "helpfully" rebuilds a cluster that already works. If you really want the builder to manage it,
go to **Hosts & SSH > Danger zone**, type the client name and click **Unlock builds**.

Prefer the terminal? Inside the app container: `flask --app "app:create_app()" import-swarm --name Homelab --manager 10.40.45.200 --user swarmbuilder --key-file -` (set `START_POLLER=0`, pipe the key on stdin so it never touches disk).

## 4. Hosts and SSH

![Client settings: SSH and hosts](docs/img/05-client-settings.png)

**Client & SSH** (top card):

| Field | What to put in |
| --- | --- |
| SSH user / Port | The account the app logs in as on every host, e.g. `root` or `deploy`, port `22`. |
| Auth | *Private key* (recommended) or *Password*. |
| Private key or password | Paste an **unencrypted** ed25519/RSA private key or the password. It is encrypted at rest and never shown again; leave the box empty to keep the stored one. |
| Use `sudo -n` | Tick this when the user is not root. The user needs passwordless sudo. |

**Hosts** (second card): add each machine with a name and IPv4 address.

- **Role**: `manager` or `worker`. Use **3 managers** (or 5). 1 manager has no failover, 2 is worse than 1
  (losing either one kills quorum).
- **Gluster brick**: tick it on the hosts that should store Gluster data (usually the 3 managers).
- **Forget key**: the app pins each host's SSH key on first contact. If you reinstall a host, click this
  so it can pin the new key. A key that changes without you asking stops the build on purpose.

Prepare the hosts first: same Linux (Debian/Ubuntu, the Gluster installer uses `apt`), reachable over SSH
from the app, and the SSH key from above in `~/.ssh/authorized_keys`.

## 5. Build a swarm

Open the client and click **Build**. At the top is the **HA report card**, which grades your plan in
plain words while you edit:

![HA report card](docs/img/09-ha-report.png)

Then the options, section by section:

![Build options: swarm and networks](docs/img/06-build-options.png)

**1. Swarm**

- *Install Docker Engine if missing* runs `get.docker.com` on hosts that don't have Docker yet.
- *Default address pool* (optional): the private range Docker carves overlay networks out of.
  Change it only if the default `10.0.0.0/8` clashes with your LAN.

**2. Networks** (one per line, all optional)

- Overlay: `name[, subnet][, encrypted][, noattach]`, e.g. `backend, 10.30.0.0/24, encrypted`.
- Macvlan: `name, parent, subnet, gateway, ip-range`. Containers get real LAN IPs; the IP range is split
  per host so two nodes never hand out the same address. A dotted parent like `eth0.30` creates the VLAN
  sub-interface for you. (Kernel rule: a host can't talk to its own macvlan containers.)
- VRFs: `name, table, interface interface…`, one systemd unit per VRF.

## 6. GlusterFS shared storage

Gluster gives every node the same folder (`/mnt/gluster` by default), so a container can move to another
node and still find its data.

![GlusterFS options](docs/img/07-build-gluster.png)

| Option | Meaning |
| --- | --- |
| Build a Gluster volume | Turn it on. The count shows how many hosts are marked as bricks. |
| Volume | Name of the volume, e.g. `gv0`. |
| Type | **replica** (full copy on every brick, the safe default), **disperse** (erasure coding, more space, more CPU) or **distributed** (no redundancy at all: one dead disk, data gone). |
| Replica | Copies kept. `3` with 3 bricks survives one host failure. |
| Arbiter | Replica 3 arbiter 1: two full copies plus a tiny tie-breaker brick. Less disk, still no split brain. |
| Disperse redundancy | For disperse only: how many bricks may die. |
| Brick root / Mount point | Where bricks live on disk and where the volume is mounted on every host. |
| Install glusterfs-server | Installs it with `apt` when missing. |
| Allow bricks on the root disk | Gluster refuses bricks on `/` unless you tick this (`force`). Fine for labs; use a separate disk in production. |

The volume is mounted on **every** host via `/etc/fstab` with backup volfile servers, so the mount
survives any single brick host being down.

Golden rule: **never put SQLite databases on Gluster.** Use local volumes for those and copy backups to Gluster.

## 7. HA with a floating VIP and add-ons

![HA: VRRP virtual IP](docs/img/08-build-ha.png)

**4. HA: VRRP virtual IP** runs Keepalived on the managers and keeps one spare IP (the VIP) alive on
whichever manager is healthy.

- **VIP**: an unused IP in the hosts' LAN. Point your DNS / port forwards at this, not at a node.
- **Interface**: the NIC that carries the LAN, e.g. `eth0` or `ens18`.
- **Router ID**: 1-255, unique per VRRP group on the LAN.
- **VIP follows container**: e.g. `npm_app`. The node running that container gets +60 priority, so the
  VIP sits where your reverse proxy actually runs instead of camping on a dead box.

**5. Add-ons** (tick what you want):

| Add-on | Ports | Notes |
| --- | --- | --- |
| Nginx Proxy Manager | 80/443 host mode, admin :81 | MariaDB password created as a Docker secret. Make the VIP follow `npm_app`. |
| Portainer CE | :9443 | Agent on every node. |
| Dozzle | :8888 | Live container logs for the whole swarm. |
| Uptime Kuma | :3001 | Pinned to the leader; its SQLite stays local. |

NPM and Portainer keep their data on the Gluster mount so they can float between managers.
Gluster is redundancy, **not** a backup. Back them up anyway.

## 8. Dry run, then the real thing

Click **Save options & refresh dry run**. Nothing touches your servers yet. The page lists every
command, per host, in order:

![Dry run](docs/img/10-dry-run.png)

- *skipped if* lines show the check that makes a step a no-op when it's already done, so re-running a
  half-finished build is safe.
- Swarm join tokens show as `<manager_token>` placeholders and never land in the log.
- If something is wrong (an even number of managers, a bad IP, bricks that don't fit the replica count) you get red errors instead of a plan.

Happy with it? At the bottom, **type the client name** into the confirm box and press **Run build for real**.
The log streams live:

![Build log](docs/img/11-build-log.png)

If a step fails, the build stops there with the error. Fix the cause and press the button again: finished
steps are skipped. One build per client at a time.

## 9. Monitoring

The client's **Dashboard** is the screenshot at the top of this page. It refreshes every 30 seconds
(or click **Refresh now**) and shows:

- **Overall / Swarm / GlusterFS / Hosts / VIPs** lights (VIPs only when keepalived is on). Green ok, amber warn, red down, grey off/unknown.
- **Network map**: the LAN, every node (green ok, amber warn, red unreachable), its CPU/RAM/disk bars,
  which node holds the **VIP**, dashed links to the Gluster volume, and chips for overlay/macvlan/VRF networks.
- **Swarm nodes and services**: node status, manager role (Leader/Reachable/Unreachable),
  engine version, service replicas (`1/1` green, partial amber, `0/x` red).
- **GlusterFS**: volume state, every brick online/offline, peers, and **heal pending** (files still being
  copied back to a brick that was down; wait for 0 before you reboot the next node).
- **Hosts**: reachability, load, CPU/RAM/disk use, Gluster mount (a mount that hangs or says
  "Transport endpoint is not connected" counts as NOT mounted), `glusterd` and `keepalived` state,
  **Self-heal** (hover it to see the last fix), uptime.
  An unreachable host shows the SSH error right in the row.

The clients page rolls all of this up into one light per client, so you can spot the sad one fast.

### Self-healing and Repair

Monitoring tells you it's on fire. Self-healing grabs the extinguisher. Build options section
**5. Self-healing** (on by default) installs a small systemd timer, `swarm-selfheal`, on every node.
Every 60 seconds (you pick) it:

| Problem | What it does |
|---|---|
| Docker engine stopped | `systemctl start docker` |
| `glusterd` stopped (brick hosts) | `systemctl restart glusterd` |
| A brick process died | `gluster volume start <vol> force` (only respawns missing bricks) |
| Gluster mount dead or missing | restarts the mount's **systemd mount unit**, never a hand `mount` |
| Containers still holding the old, dead mount (or that started before the mount at boot) | managers: `docker service update --force <service>`; workers: stop that task so Swarm replaces it; plain containers: `docker restart` |
| Files waiting to heal | `gluster volume heal <vol>` (first brick host only) |

It also tells `needrestart` to leave glusterd, docker, containerd and keepalived alone, and the build
writes the Gluster mount into fstab with `x-systemd.after=glusterd.service` (never `requires`, so a
glusterd restart doesn't unmount anything) and `nofail` (a broken volume can't hang the boot).

Why the fuss about systemd: a FUSE mount started by plain `mount` lives inside whatever started it (an SSH
session, a service). When that thing stops or gets restarted by `needrestart`, the mount dies with it, a
minute later, with "Transport endpoint is not connected". Mounts owned by their own mount unit don't care.
Re-running a build on an older cluster moves an existing hand-made mount over to its unit (containers on it
get replaced by the watchdog right after).

Every fix is logged: `journalctl -t swarm-selfheal` on the node, `/var/lib/swarm-selfheal/actions.log`,
and the dashboard's Self-heal column.

**A whole node down** is Swarm's job, and it already does it: replicated services move to the other nodes
by themselves. With 3 managers the swarm survives one dead manager; with replica 3 Gluster the volume
stays writable with one brick host gone. When the node comes back, its own watchdog fixes its mount and
stale containers, and Gluster copies the missed files back (watch **heal pending** go to 0).

The **Repair** tab does all of the above right now, on demand: it installs or refreshes the watchdog on every
node, runs it once per node (brick hosts first), then shows `docker node ls` / `docker service ls` and the
latest fixes. Same deal as a build: dry run first, type the client name to run it. Imported clients stay locked
here too; if a cluster already has its own watchdog, keep it locked so two medics don't fight over one patient.

### Updates and rolling upgrades

Unpatched clusters don't die of old age, they die of a CVE with a logo. The **Updates** tab has two parts.

**1. The checker** (read-only, works on imported clients too). Press **Check for updates now**, or wait: it
re-checks every client by itself every 6 hours. Per host it shows:

- OS and kernel, and how many package updates are waiting, with the **security** ones counted separately
  (click to see every package, old version → new version).
- **Docker engine** and **GlusterFS** versions, and what they'd move to.
- **Reboot pending**: a newer kernel installed than the one running, `/var/run/reboot-required`, or
  needrestart saying so. Services still running old libraries are listed too.
- A plain-words verdict per host (up to date / updates / needs attention / security) and, for the whole cluster,
  version drift between hosts, services that **blip** (single replica: restarts once on another node, a few
  seconds) and services that **go dark** (pinned to one host by hostname or a node label: down while that
  host upgrades). The Clients page gets an **Updates** pill too.

It runs `apt-get update` (or `dnf makecache`) to refresh package lists when it has root or sudo, then only
simulates (`apt-get -s`). Nothing gets installed.

![Updates tab](docs/img/14-updates.png)

**2. The rolling upgrade button.** One host at a time, hosts holding a Keepalived VIP last, so the cluster never
goes down:

| Step | What happens | Refuses or stops when |
|---|---|---|
| Check | refresh package lists, count updates, reboot needed? Hosts with nothing to do are skipped entirely | |
| Swarm preflight | from another manager | any other node not Ready or not Active, a manager unreachable, fewer than 3 managers, quorum would break |
| Gluster preflight | from another brick host | a peer disconnected, a brick offline, anything waiting to heal, split-brain, replica 2 without arbiter, plain distributed volume |
| Drain | `docker node update --availability drain`, waits until every service runs elsewhere | a service doesn't settle in 10 min (you pick). Services that can only run on this host are named and skipped |
| VIPs | stops keepalived on the host, checks every VIP left and answers from another node | a VIP doesn't answer elsewhere: keepalived starts again |
| Upgrade | `apt-get upgrade --with-new-pkgs` (keeps old config files, respects `apt-mark hold`) or `dnf upgrade`. **needrestart in list-only mode** and the self-heal timer paused | the package manager fails |
| Reboot | only when needed: new kernel, reboot-required, or Gluster packages changed (old brick processes keep running until a restart). Or always, if you pick that. Waits for the host to come back with a new boot id | it isn't back in 15 min |
| Back | docker, glusterd, Gluster mounts (restarted via their **systemd unit**, never a hand mount), node Ready | something won't start |
| Heal | every brick online again, heals back to zero | split-brain, or heals not done in 1 h (you pick) |
| Activate | `--availability active`, keepalived and the self-heal timer back, then the next host | |

When anything fails, it stops with that host **still drained**. That's deliberate: a drained host runs nothing, so
its work is already safe on the others. Fix the problem and press the button again; the host carries on where it
stopped and finished hosts are skipped. Swarm doesn't move tasks back to an upgraded host by itself; that's normal.

After a Gluster major version upgrade, the last step prints the cluster op-version. Raising it is one-way, so
it's left to you: `gluster volume set all cluster.op-version <max>`.

Options: which hosts, reboot only-when-needed or always, how long to wait for services to move and for heals.
Same deal as builds: dry run first (every command, per host), type the client name to run it. **Imported clients**
are locked; the Updates tab has its own unlock that allows upgrades only, builds and repairs stay locked. The SSH
user needs root or passwordless sudo for the upgrade.

## 10. Account and forgotten password

Click your username (top right) to change your password later. You need the current one.

![Account page](docs/img/13-account.png)

**Forgot it?** On the Docker host, reset the account back to `admin / admin` (with the forced change):

```bash
# swarm stack: run on the node where the container lives
docker exec -e START_POLLER=0 $(docker ps -q -f name=swarm-builder_app) \
  flask --app 'app:create_app()' reset-admin
```

Then log in with `admin / admin` immediately and set a new password.
Five wrong passwords in a row lock that IP out for 5 minutes.

---

## Security notes

- First login is `admin / admin` with a **mandatory** password change before any other page or API works.
- SSH keys/passwords are encrypted at rest (Fernet) with a master key from a Docker secret.
- Host keys are pinned on first connect; a changed key stops the build/poll for that host.
- Swarm join tokens are captured in memory only and redacted in build logs.
- CSRF on every form, login lockout after 5 failures, session cookies HttpOnly + SameSite (+ Secure with `COOKIE_SECURE=1`).

## Run locally / develop

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt pytest
pytest -q
DATA_DIR=./data START_POLLER=1 flask --app 'app:create_app()' run
# open http://127.0.0.1:5000 and log in with admin / admin
```

Environment variables:

| Variable | Default | Meaning |
| --- | --- | --- |
| `DATA_DIR` | `/data` | SQLite database and generated keys. |
| `MASTER_KEY_FILE` | (generated in `DATA_DIR`) | Fernet key that encrypts stored SSH secrets. |
| `SECRET_KEY_FILE` | (generated in `DATA_DIR`) | Flask session signing key. |
| `ADMIN_PASSWORD_FILE` / `ADMIN_PASSWORD` | unset → `admin` + forced change | Only used when the database has no users yet. |
| `ADMIN_USER` | `admin` | Username of the first account. |
| `POLL_INTERVAL` | `30` | Seconds between status polls. |
| `START_POLLER` | `1` | `0` turns the background poller (and the update checker) off. |
| `UPDATE_CHECK_HOURS` | `6` | Hours between automatic update checks per client. `0` = only when you press the button. |
| `COOKIE_SECURE` | `0` | `1` = cookies only over HTTPS. |

## Layout

| Path | What |
| --- | --- |
| `app/builder.py` | plan generation, validation, HA report, build runner |
| `app/monitor.py` | SSH poller + parsers for docker / gluster XML / host stats |
| `app/updates.py` | update checker, advice, rolling upgrade plan |
| `app/selfheal.py` | self-heal watchdog, mount units, Repair plan |
| `app/importer.py` | read-only discovery of an existing swarm (import) |
| `app/addons.py` | stack files for NPM, Portainer, Dozzle, Uptime Kuma |
| `app/ssh.py` | paramiko wrapper with host key pinning |
| `app/views.py` | routes, login, forced first-login password change |
| `deploy/swarm-builder.yml` | stack for this app |
| `docs/img/` | screenshots for this guide (demo data only) |
