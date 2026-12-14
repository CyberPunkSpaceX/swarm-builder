import functools
import json
import threading
import time

from flask import (Blueprint, abort, current_app, flash, jsonify, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from . import addons, builder, crypto, importer, monitor, updates
from .db import client_config, get_db

bp = Blueprint("main", __name__)

_fails = {}
_fails_lock = threading.Lock()


def login_required(view):
    @functools.wraps(view)
    def wrapped(*a, **kw):
        if not session.get("uid"):
            return redirect(url_for("main.login", next=request.path))
        return view(*a, **kw)
    return wrapped


# Endpoints a user who still has the factory password may reach. Everything else bounces to the
# password change page, including the JSON APIs.
_FORCED_CHANGE_OK = {"main.login", "main.logout", "main.change_password", "main.healthz", "static"}


@bp.before_app_request
def _force_password_change():
    if session.get("uid") and session.get("must_change_pw") \
            and request.endpoint not in _FORCED_CHANGE_OK:
        if request.path.startswith("/api/"):
            return jsonify(error="password change required"), 403
        return redirect(url_for("main.change_password"))
    return None


def _check_new_password(new, confirm, current_hash, username):
    """Return an error message, or None when the new password is acceptable."""
    if new != confirm:
        return "The two new passwords do not match."
    if len(new) < 12:
        return "New password needs at least 12 characters."
    if new.lower() in {"admin", username.lower(), "password", "adminadmin12", "administrator"}:
        return "Nice try. Pick something a botnet won't guess first."
    if check_password_hash(current_hash, new):
        return "That's the password you already have. Pick a new one."
    return None


def _client(cid):
    row = get_db().execute("SELECT * FROM clients WHERE id=?", (cid,)).fetchone()
    if row is None:
        abort(404)
    return row


def _hosts(cid):
    return get_db().execute("SELECT * FROM hosts WHERE client_id=? ORDER BY position, id",
                            (cid,)).fetchall()


# ------------------------------------------------------------------ auth

@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ip = request.headers.get("X-Real-IP") or request.remote_addr
        with _fails_lock:
            n, until = _fails.get(ip, (0, 0))
        if until > time.time():
            flash("Too many tries. Take five minutes and a deep breath.", "error")
            return render_template("login.html"), 429
        user = get_db().execute("SELECT * FROM users WHERE username=?",
                                (request.form.get("username", ""),)).fetchone()
        if user and check_password_hash(user["password_hash"], request.form.get("password", "")):
            with _fails_lock:
                _fails.pop(ip, None)
            session.clear()
            session["uid"] = user["id"]
            session["user"] = user["username"]
            if user["must_change_pw"]:
                session["must_change_pw"] = True
                flash("First login: set your own password before the fun starts.", "ok")
                return redirect(url_for("main.change_password"))
            nxt = request.args.get("next", "")
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//")
                            else url_for("main.clients"))
        with _fails_lock:
            n += 1
            _fails[ip] = (n, time.time() + 300 if n >= 5 else 0)
        flash("Nope. Wrong username or password.", "error")
    return render_template("login.html")


@bp.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("main.login"))


@bp.route("/welcome/password", methods=["GET", "POST"])
@login_required
def change_password():
    """Forced first-login password change. Already logged in with admin/admin, so no 'current'."""
    if not session.get("must_change_pw"):
        return redirect(url_for("main.account"))
    if request.method == "POST":
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE id=?", (session["uid"],)).fetchone()
        new = request.form.get("new", "")
        err = _check_new_password(new, request.form.get("confirm", ""), user["password_hash"],
                                  user["username"])
        if err:
            flash(err, "error")
        else:
            db.execute("UPDATE users SET password_hash=?, must_change_pw=0 WHERE id=?",
                       (generate_password_hash(new), user["id"]))
            db.commit()
            session.pop("must_change_pw", None)
            flash("Password set. admin/admin is dead, long live you.", "ok")
            return redirect(url_for("main.clients"))
    return render_template("change_password.html")


@bp.route("/account", methods=["GET", "POST"])
@login_required
def account():
    if request.method == "POST":
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE id=?", (session["uid"],)).fetchone()
        new = request.form.get("new", "")
        if not check_password_hash(user["password_hash"], request.form.get("current", "")):
            flash("Current password is wrong.", "error")
        else:
            err = _check_new_password(new, request.form.get("confirm", new), user["password_hash"],
                                      user["username"])
            if err:
                flash(err, "error")
            else:
                db.execute("UPDATE users SET password_hash=?, must_change_pw=0 WHERE id=?",
                           (generate_password_hash(new), user["id"]))
                db.commit()
                flash("Password changed.", "ok")
    return render_template("account.html")


# ------------------------------------------------------------------ clients

@bp.route("/")
def index():
    return redirect(url_for("main.clients"))


@bp.route("/clients", methods=["GET", "POST"])
@login_required
def clients():
    db = get_db()
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        if not name:
            flash("A client needs a name. Even the bad ones.", "error")
        else:
            try:
                cur = db.execute("INSERT INTO clients (name, notes) VALUES (?, ?)",
                                 (name, request.form.get("notes", "").strip()))
                db.commit()
                return redirect(url_for("main.client_settings", cid=cur.lastrowid))
            except Exception:  # noqa: BLE001 - unique constraint
                flash("A client with that name already exists.", "error")
    rows = []
    for c in db.execute("SELECT * FROM clients ORDER BY name"):
        hosts = _hosts(c["id"])
        cfg = client_config(c)
        rows.append({"c": c, "hosts": len(hosts), "imported": bool(cfg.get("imported")),
                     "updates": updates.summary(updates.load(db, c["id"])),
                     "summary": monitor.summarize(monitor.get(c["id"]), hosts, cfg)})
    return render_template("clients.html", rows=rows)


@bp.route("/clients/<int:cid>")
@login_required
def dashboard(cid):
    c = _client(cid)
    return render_template("dashboard.html", c=c, cfg=client_config(c), hosts=_hosts(cid))


@bp.route("/clients/<int:cid>/settings", methods=["GET", "POST"])
@login_required
def client_settings(cid):
    c = _client(cid)
    db = get_db()
    if request.method == "POST":
        f = request.form
        secret_enc = c["ssh_secret_enc"]
        if f.get("ssh_secret", "").strip():
            secret_enc = crypto.encrypt(f["ssh_secret"].strip() + ("\n" if f.get("ssh_auth") == "key" else ""))
        try:
            port = int(f.get("ssh_port") or 22)
        except ValueError:
            port = 22
        db.execute("UPDATE clients SET name=?, notes=?, ssh_user=?, ssh_port=?, ssh_auth=?, "
                   "ssh_secret_enc=?, use_sudo=? WHERE id=?",
                   (f.get("name", c["name"]).strip() or c["name"], f.get("notes", ""),
                    f.get("ssh_user", "root").strip() or "root", port,
                    "password" if f.get("ssh_auth") == "password" else "key",
                    secret_enc, 1 if f.get("use_sudo") else 0, cid))
        db.commit()
        flash("Saved.", "ok")
        return redirect(url_for("main.client_settings", cid=cid))
    return render_template("settings.html", c=c, hosts=_hosts(cid), cfg=client_config(c))


@bp.route("/clients/<int:cid>/delete", methods=["POST"])
@login_required
def client_delete(cid):
    c = _client(cid)
    if request.form.get("confirm") != c["name"]:
        flash("Type the client name exactly to delete it.", "error")
        return redirect(url_for("main.client_settings", cid=cid))
    db = get_db()
    db.execute("DELETE FROM clients WHERE id=?", (cid,))
    db.commit()
    flash(f"{c['name']} deleted. It had a good run.", "ok")
    return redirect(url_for("main.clients"))


@bp.route("/clients/<int:cid>/hosts", methods=["POST"])
@login_required
def host_add(cid):
    _client(cid)
    f = request.form
    name, ip = f.get("name", "").strip(), f.get("ip", "").strip()
    if not name or not builder.IP_RE.match(ip):
        flash("Host needs a name and an IPv4 address.", "error")
    else:
        db = get_db()
        pos = db.execute("SELECT COALESCE(MAX(position), 0) + 1 FROM hosts WHERE client_id=?",
                         (cid,)).fetchone()[0]
        db.execute("INSERT INTO hosts (client_id, name, ip, role, gluster, position) VALUES (?,?,?,?,?,?)",
                   (cid, name, ip, "worker" if f.get("role") == "worker" else "manager",
                    1 if f.get("gluster") else 0, pos))
        db.commit()
    return redirect(url_for("main.client_settings", cid=cid))


@bp.route("/clients/<int:cid>/hosts/<int:hid>", methods=["POST"])
@login_required
def host_update(cid, hid):
    _client(cid)
    db = get_db()
    action = request.form.get("action")
    if action == "delete":
        db.execute("DELETE FROM hosts WHERE id=? AND client_id=?", (hid, cid))
    elif action == "forget_key":
        db.execute("UPDATE hosts SET host_key='' WHERE id=? AND client_id=?", (hid, cid))
        flash("Host key forgotten; the next connection pins a new one.", "ok")
    elif action == "save":
        f = request.form
        db.execute("UPDATE hosts SET role=?, gluster=? WHERE id=? AND client_id=?",
                   ("worker" if f.get("role") == "worker" else "manager",
                    1 if f.get("gluster") else 0, hid, cid))
    db.commit()
    return redirect(url_for("main.client_settings", cid=cid))


# ------------------------------------------------------------------ import an existing swarm

@bp.route("/clients/import", methods=["GET", "POST"])
@login_required
def client_import():
    f = request.form
    if request.method == "POST":
        name = f.get("name", "").strip()
        ip = f.get("manager_ip", "").strip()
        secret = f.get("ssh_secret", "").strip()
        auth = "password" if f.get("ssh_auth") == "password" else "key"
        try:
            port = int(f.get("ssh_port") or 22)
        except ValueError:
            port = 22
        user = f.get("ssh_user", "root").strip() or "root"
        use_sudo = bool(f.get("use_sudo"))
        if not name:
            flash("Give the imported swarm a client name.", "error")
        elif get_db().execute("SELECT 1 FROM clients WHERE name=?", (name,)).fetchone():
            flash("A client with that name already exists.", "error")
        elif not builder.IP_RE.match(ip):
            flash("Manager address must be an IPv4 address.", "error")
        elif not secret:
            flash("Paste the SSH key or password. Discovery can't read minds, only clusters.", "error")
        else:
            if auth == "key":
                secret += "\n"
            try:
                data = importer.discover(ip, port, user, auth, secret, use_sudo)
            except importer.DiscoveryError as e:
                flash(str(e), "error")
            else:
                token = importer.stash(data, {
                    "name": name, "notes": f.get("notes", "").strip(), "ssh_user": user,
                    "ssh_port": port, "ssh_auth": auth, "use_sudo": use_sudo,
                    "ssh_secret_enc": crypto.encrypt(secret)})
                return redirect(url_for("main.client_import_review", token=token))
    return render_template("import.html", f=f)


@bp.route("/clients/import/<token>", methods=["GET", "POST"])
@login_required
def client_import_review(token):
    item = importer.take(token, peek=True)
    if item is None:
        flash("That import preview expired. Run discovery again.", "error")
        return redirect(url_for("main.client_import"))
    data, sf = item["data"], item["ssh"]
    if request.method == "POST":
        picked = set(request.form.getlist("host"))
        hosts = [h for h in data["hosts"] if h["ip"] in picked]
        if not hosts:
            flash("Pick at least one host to import.", "error")
            return redirect(url_for("main.client_import_review", token=token))
        db = get_db()
        try:
            cur = db.execute(
                "INSERT INTO clients (name, notes, ssh_user, ssh_port, ssh_auth, ssh_secret_enc, "
                "use_sudo, config_json) VALUES (?,?,?,?,?,?,?,?)",
                (sf["name"], sf["notes"], sf["ssh_user"], sf["ssh_port"], sf["ssh_auth"],
                 sf["ssh_secret_enc"], 1 if sf["use_sudo"] else 0, json.dumps(data["config"])))
        except Exception:  # noqa: BLE001 - unique constraint
            flash("A client with that name appeared in the meantime. Pick another name.", "error")
            return redirect(url_for("main.client_import"))
        cid = cur.lastrowid
        for pos, h in enumerate(hosts, 1):
            key = data["manager_host_key"] if h["ip"] == data["manager_ip"] else ""
            db.execute("INSERT INTO hosts (client_id, name, ip, role, gluster, host_key, position) "
                       "VALUES (?,?,?,?,?,?,?)",
                       (cid, h["name"], h["ip"], h["role"], 1 if h["gluster"] else 0, key, pos))
        db.commit()
        importer.take(token)
        threading.Thread(target=monitor.poll_client, daemon=True,
                         args=(current_app.config["DATABASE"], cid)).start()
        flash(f"Imported {sf['name']}: {len(hosts)} hosts. Nothing on the cluster was touched. "
              "First poll is running.", "ok")
        return redirect(url_for("main.dashboard", cid=cid))
    return render_template("import_review.html", data=data, sf=sf, token=token)


@bp.route("/clients/<int:cid>/unlock", methods=["POST"])
@login_required
def client_unlock(cid):
    c = _client(cid)
    if request.form.get("confirm") != c["name"]:
        flash("Type the client name exactly to unlock builds.", "error")
        return redirect(url_for("main.client_settings", cid=cid))
    cfg = client_config(c)
    cfg["build_locked"] = False
    db = get_db()
    db.execute("UPDATE clients SET config_json=? WHERE id=?", (json.dumps(cfg), cid))
    db.commit()
    flash("Builds unlocked. The Build tab can now SSH in and change things. Dry run first, always.",
          "ok")
    return redirect(url_for("main.build", cid=cid))


# ------------------------------------------------------------------ build wizard

def _lines(text):
    return [ln.strip() for ln in (text or "").splitlines() if ln.strip() and not ln.strip().startswith("#")]


def _form_to_config(f, old):
    cfg = builder.default_config()
    cfg["install_docker"] = bool(f.get("install_docker"))
    cfg["default_addr_pool"] = f.get("default_addr_pool", "").strip()
    nets = []
    for ln in _lines(f.get("networks")):
        parts = [p.strip() for p in ln.split(",")]
        nets.append({"name": parts[0],
                     "subnet": next((p for p in parts[1:] if "/" in p), ""),
                     "encrypted": "encrypted" in parts[1:],
                     "attachable": "noattach" not in parts[1:]})
    cfg["networks"] = nets
    macs = []
    for ln in _lines(f.get("macvlans")):
        p = [x.strip() for x in ln.split(",")] + [""] * 5
        macs.append({"name": p[0], "parent": p[1], "subnet": p[2], "gateway": p[3], "ip_range": p[4]})
    cfg["macvlans"] = macs
    vrfs = []
    for ln in _lines(f.get("vrfs")):
        p = [x.strip() for x in ln.split(",")] + ["", ""]
        vrfs.append({"name": p[0], "table": p[1], "interfaces": p[2].split()})
    cfg["vrfs"] = vrfs

    g = cfg["gluster"]
    g.update(enabled=bool(f.get("g_enabled")), install=bool(f.get("g_install")),
             volume=f.get("g_volume", "gv0").strip(), type=f.get("g_type", "replica"),
             arbiter=bool(f.get("g_arbiter")), brick_root=f.get("g_brick_root", "").strip(),
             mount_point=f.get("g_mount_point", "").strip(), force=bool(f.get("g_force")))
    for key, default in (("replica", 3), ("redundancy", 1)):
        try:
            g[key] = int(f.get(f"g_{key}", default))
        except ValueError:
            g[key] = default

    k = cfg["keepalived"]
    k.update(enabled=bool(f.get("k_enabled")), vip=f.get("k_vip", "").strip(),
             interface=f.get("k_interface", "eth0").strip(),
             track_container=f.get("k_track", "").strip(),
             auth_pass=old.get("keepalived", {}).get("auth_pass") or builder.new_auth_pass())
    try:
        k["router_id"] = int(f.get("k_router_id", 51))
    except ValueError:
        k["router_id"] = 51
    sh = cfg["self_heal"]
    sh.update(enabled=bool(f.get("sh_enabled")), force_update=bool(f.get("sh_force")))
    try:
        sh["interval"] = int(f.get("sh_interval", 60))
    except ValueError:
        sh["interval"] = 60
    cfg["addons"] = {a: bool(f.get(f"a_{a}")) for a in addons.CATALOG}
    # Things the build form doesn't edit but an import set: keep them.
    for key in ("imported", "build_locked", "updates"):
        if key in old:
            cfg[key] = old[key]
    for sect, keys in (("gluster", ("monitor_volumes", "mounts")), ("keepalived", ("vips",))):
        for key in keys:
            if key in old.get(sect, {}):
                cfg[sect][key] = old[sect][key]
    return cfg


@bp.route("/clients/<int:cid>/build", methods=["GET", "POST"])
@login_required
def build(cid):
    c = _client(cid)
    hosts = _hosts(cid)
    db = get_db()
    cfg = client_config(c)
    if request.method == "POST":
        cfg = _form_to_config(request.form, cfg)
        db.execute("UPDATE clients SET config_json=? WHERE id=?", (json.dumps(cfg), cid))
        db.commit()
        flash("Options saved. Review the dry run below before you press the big button.", "ok")
        return redirect(url_for("main.build", cid=cid) + "#plan")
    errors = builder.validate(hosts, cfg)
    plan = [] if errors else builder.plan_preview(builder.build_plan(hosts, cfg))
    builds = db.execute("SELECT id, started_at, finished_at, status, kind FROM builds WHERE client_id=? "
                        "ORDER BY id DESC LIMIT 10", (cid,)).fetchall()
    return render_template("build.html", c=c, hosts=hosts, cfg=cfg, errors=errors, plan=plan,
                           ha=builder.ha_report(hosts, cfg), builds=builds,
                           catalog=addons.CATALOG, running=builder.is_running(cid))


@bp.route("/clients/<int:cid>/build/run", methods=["POST"])
@login_required
def build_run(cid):
    c = _client(cid)
    if request.form.get("confirm") != c["name"]:
        flash("Type the client name to confirm. This SSHes into real machines.", "error")
        return redirect(url_for("main.build", cid=cid) + "#plan")
    if not c["ssh_secret_enc"]:
        flash("Set an SSH key or password in client settings first.", "error")
        return redirect(url_for("main.build", cid=cid))
    if builder.validate(_hosts(cid), client_config(c)):
        flash("Fix the plan errors first.", "error")
        return redirect(url_for("main.build", cid=cid))
    bid = builder.start_build(current_app.config["DATABASE"], cid)
    if bid is None:
        flash("A build is already running for this client. One fire at a time.", "error")
        return redirect(url_for("main.build", cid=cid))
    return redirect(url_for("main.build_log", cid=cid, bid=bid))


@bp.route("/clients/<int:cid>/repair")
@login_required
def repair(cid):
    c = _client(cid)
    hosts = _hosts(cid)
    cfg = client_config(c)
    errors = builder.validate(hosts, cfg)
    plan = [] if errors else builder.plan_preview(builder.plan_for("repair", hosts, cfg))
    runs = get_db().execute("SELECT id, started_at, finished_at, status, kind FROM builds WHERE client_id=? "
                            "AND kind='repair' ORDER BY id DESC LIMIT 10", (cid,)).fetchall()
    return render_template("repair.html", c=c, hosts=hosts, cfg=cfg, errors=errors, plan=plan,
                           runs=runs, running=builder.is_running(cid))


@bp.route("/clients/<int:cid>/repair/run", methods=["POST"])
@login_required
def repair_run(cid):
    c = _client(cid)
    if request.form.get("confirm") != c["name"]:
        flash("Type the client name to confirm. This SSHes into real machines.", "error")
        return redirect(url_for("main.repair", cid=cid))
    if not c["ssh_secret_enc"]:
        flash("Set an SSH key or password in client settings first.", "error")
        return redirect(url_for("main.repair", cid=cid))
    if builder.validate(_hosts(cid), client_config(c)):
        flash("Fix the plan errors first.", "error")
        return redirect(url_for("main.repair", cid=cid))
    bid = builder.start_build(current_app.config["DATABASE"], cid, kind="repair")
    if bid is None:
        flash("A build or repair is already running for this client. One fire at a time.", "error")
        return redirect(url_for("main.repair", cid=cid))
    return redirect(url_for("main.build_log", cid=cid, bid=bid))


# ------------------------------------------------------------------ updates + rolling upgrade

def _save_cfg(cid, cfg):
    db = get_db()
    db.execute("UPDATE clients SET config_json=? WHERE id=?", (json.dumps(cfg), cid))
    db.commit()


@bp.route("/clients/<int:cid>/updates")
@login_required
def updates_page(cid):
    c = _client(cid)
    hosts = _hosts(cid)
    cfg = client_config(c)
    check = updates.load(get_db(), cid)
    status = monitor.get(cid)
    advice = {h["id"]: updates.advise_host((check or {}).get("hosts", {}).get(h["id"])) for h in hosts}
    notes, blockers = updates.advise_cluster(check or {}, hosts, cfg, status)
    errors = updates.upgrade_errors(hosts, cfg)
    plan, order = [], []
    if not errors:
        try:
            steps = builder.plan_for("upgrade", hosts, cfg, status)
            plan = builder.plan_preview(steps)
            only = set(updates.options(cfg)["only_hosts"] or [])
            order = [h["name"] for h in updates.order_hosts(hosts, status, only)]
        except builder.PlanError as e:
            errors = e.args[0]
    runs = get_db().execute("SELECT id, started_at, finished_at, status, kind FROM builds WHERE client_id=? "
                            "AND kind='upgrade' ORDER BY id DESC LIMIT 10", (cid,)).fetchall()
    work = [h for h in hosts if advice[h["id"]]["level"] in ("info", "warn", "urgent")]
    return render_template("updates.html", c=c, hosts=hosts, cfg=cfg, check=check, advice=advice,
                           notes=notes, blockers=[b for b in blockers if b not in errors],
                           errors=errors, plan=plan, order=order, runs=runs, work=work,
                           opts=updates.options(cfg), checking=updates.is_checking(cid),
                           running=builder.is_running(cid), now=time.time())


@bp.route("/clients/<int:cid>/updates/check", methods=["POST"])
@login_required
def updates_check(cid):
    c = _client(cid)
    if not c["ssh_secret_enc"]:
        flash("Set an SSH key or password in client settings first.", "error")
    elif updates.start_check(current_app.config["DATABASE"], cid):
        flash("Checking every host. apt is slow; this page refreshes itself.", "ok")
    else:
        flash("A check is already running. Patience is also a security control.", "error")
    return redirect(url_for("main.updates_page", cid=cid))


@bp.route("/clients/<int:cid>/updates/options", methods=["POST"])
@login_required
def updates_options(cid):
    c = _client(cid)
    cfg = client_config(c)
    f = request.form
    opts = updates.options(cfg)
    opts["reboot"] = "always" if f.get("reboot") == "always" else "needed"
    for key, lo, hi in (("converge_timeout", 60, 3600), ("heal_timeout", 300, 6 * 3600)):
        try:
            opts[key] = min(hi, max(lo, int(f.get(key, opts[key]))))
        except ValueError:
            pass
    ids = {h["id"] for h in _hosts(cid)}
    picked = [int(x) for x in f.getlist("host") if x.isdigit() and int(x) in ids]
    opts["only_hosts"] = [] if len(picked) == len(ids) else picked
    if not picked:
        flash("Pick at least one host. Upgrading nothing is very safe but not very useful.", "error")
        return redirect(url_for("main.updates_page", cid=cid) + "#upgrade")
    cfg["updates"] = opts
    _save_cfg(cid, cfg)
    flash("Upgrade options saved. The dry run below shows exactly what will happen.", "ok")
    return redirect(url_for("main.updates_page", cid=cid) + "#plan")


@bp.route("/clients/<int:cid>/updates/unlock", methods=["POST"])
@login_required
def updates_unlock(cid):
    c = _client(cid)
    cfg = client_config(c)
    opts = updates.options(cfg)
    if request.form.get("action") == "lock":
        opts["unlocked"] = False
        flash("Upgrades locked again.", "ok")
    elif request.form.get("confirm") != c["name"]:
        flash("Type the client name exactly to unlock upgrades.", "error")
        return redirect(url_for("main.updates_page", cid=cid) + "#upgrade")
    else:
        opts["unlocked"] = True
        flash("Upgrades unlocked for this client. Builds and repairs stay locked.", "ok")
    cfg["updates"] = opts
    _save_cfg(cid, cfg)
    return redirect(url_for("main.updates_page", cid=cid) + "#upgrade")


@bp.route("/clients/<int:cid>/updates/run", methods=["POST"])
@login_required
def updates_run(cid):
    c = _client(cid)
    if request.form.get("confirm") != c["name"]:
        flash("Type the client name to confirm. This reboots real machines.", "error")
        return redirect(url_for("main.updates_page", cid=cid) + "#plan")
    if not c["ssh_secret_enc"]:
        flash("Set an SSH key or password in client settings first.", "error")
        return redirect(url_for("main.updates_page", cid=cid))
    if updates.upgrade_errors(_hosts(cid), client_config(c)):
        flash("Fix the plan errors first.", "error")
        return redirect(url_for("main.updates_page", cid=cid) + "#plan")
    bid = builder.start_build(current_app.config["DATABASE"], cid, kind="upgrade")
    if bid is None:
        flash("A build, repair or upgrade is already running for this client. One fire at a time.", "error")
        return redirect(url_for("main.updates_page", cid=cid))
    return redirect(url_for("main.build_log", cid=cid, bid=bid))


@bp.route("/clients/<int:cid>/builds/<int:bid>")
@login_required
def build_log(cid, bid):
    c = _client(cid)
    b = get_db().execute("SELECT * FROM builds WHERE id=? AND client_id=?", (bid, cid)).fetchone()
    if b is None:
        abort(404)
    return render_template("build_log.html", c=c, b=b)


@bp.route("/api/clients/<int:cid>/builds/<int:bid>")
@login_required
def api_build(cid, bid):
    b = get_db().execute("SELECT * FROM builds WHERE id=? AND client_id=?", (bid, cid)).fetchone()
    if b is None:
        abort(404)
    return jsonify(status=b["status"], log=b["log"], finished_at=b["finished_at"])


# ------------------------------------------------------------------ status API

def _status_payload(cid):
    c = _client(cid)
    hosts = _hosts(cid)
    cfg = client_config(c)
    st = monitor.get(cid)
    return {
        "client": c["name"],
        "summary": monitor.summarize(st, hosts, cfg),
        "status": st,
        "hosts": [{"id": h["id"], "name": h["name"], "ip": h["ip"], "role": h["role"],
                   "gluster": bool(h["gluster"])} for h in hosts],
        "config": {"vip": cfg["keepalived"]["vip"] if cfg["keepalived"]["enabled"] else None,
                   "vips": [{"vip": v, "label": _vip_label(cfg, v)} for v in monitor.vip_list(cfg)],
                   "volumes": monitor.volumes_to_watch(cfg) if cfg["gluster"]["enabled"] else [],
                   "mounts": _mount_volumes(cfg) if cfg["gluster"]["enabled"] else [],
                   "imported": cfg.get("imported"),
                   "self_heal": builder.selfheal.enabled(cfg),
                   "gluster": cfg["gluster"]["enabled"], "volume": cfg["gluster"]["volume"],
                   "macvlans": cfg.get("macvlans", []), "vrfs": cfg.get("vrfs", []),
                   "networks": cfg.get("networks", [])},
    }


def _mount_volumes(cfg):
    """[{"mount": "/mnt/gluster", "volume": "swarmdata"}] for the capacity table."""
    g = cfg["gluster"]
    known = {m.get("target"): m.get("volume") for m in (cfg.get("imported") or {}).get("mounts", [])}
    known.setdefault(g["mount_point"], g["volume"])
    return [{"mount": mp, "volume": known.get(mp, "")} for mp in monitor.mount_points(cfg)]


def _vip_label(cfg, vip):
    for v in cfg["keepalived"].get("vips") or []:
        if v.get("vip") == vip:
            return v.get("instance") or ""
    return ""


@bp.route("/api/clients/<int:cid>/status")
@login_required
def api_status(cid):
    return jsonify(_status_payload(cid))


@bp.route("/api/clients/<int:cid>/refresh", methods=["POST"])
@login_required
def api_refresh(cid):
    _client(cid)
    monitor.poll_client(current_app.config["DATABASE"], cid)
    return jsonify(_status_payload(cid))


@bp.route("/healthz")
def healthz():
    return "ok"
