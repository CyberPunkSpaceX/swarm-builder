# Swarm Builder

Builds Docker Swarm clusters over SSH, with GlusterFS, VRRP HA and handy add-ons, then keeps an eye on them.
Multi-client (MSP style): log in, pick a client, see its network map and live swarm / Gluster / host health.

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

## Security notes

- SSH keys/passwords are encrypted at rest (Fernet) with a master key from a Docker secret.
- Host keys are pinned on first connect; a changed key stops the build/poll for that host.
- Swarm join tokens are captured in memory only and redacted in build logs.
- CSRF on every form, login lockout after 5 failures, one admin account (change the password under *Account*).

## Run locally

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt pytest
pytest -q
DATA_DIR=./data ADMIN_PASSWORD='pick-something-long' START_POLLER=1 flask --app 'app:create_app()' run
```

## Deploy (swarm stack)

The image is built by GitHub Actions on every push to `main` → `ghcr.io/cyberpunkspacex/swarm-builder`.

On a manager, once:

```bash
openssl rand -base64 32 | docker secret create swarmbuilder_master_key -
openssl rand -hex 32    | docker secret create swarmbuilder_flask_secret -
openssl rand -base64 18 | tee /dev/tty | docker secret create swarmbuilder_admin_password -   # note it in Vaultwarden
docker stack deploy --with-registry-auth -c deploy/swarm-builder.yml swarm-builder
```

The app listens on `:8089`. SQLite lives on a local volume, so the service is pinned to one node (`CP-DOCKER-SWARM-01`).
**Back up the volume and the master key together**: without the key, stored SSH secrets are unreadable.

## Layout

| Path | What |
| --- | --- |
| `app/builder.py` | plan generation, validation, HA report, build runner |
| `app/monitor.py` | SSH poller + parsers for docker / gluster XML / host stats |
| `app/addons.py` | stack files for NPM, Portainer, Dozzle, Uptime Kuma |
| `app/ssh.py` | paramiko wrapper with host key pinning |
| `app/views.py` | routes |
| `deploy/swarm-builder.yml` | stack for this app |
