/* Dashboard: draws the network map and fills status tables. Everything goes through
   textContent / createElement, so a host named <script> stays a weird host name. */
(function () {
  "use strict";
  const SVGNS = "http://www.w3.org/2000/svg";
  const csrf = document.querySelector('meta[name="csrf-token"]').content;

  function el(tag, attrs, text) {
    const e = document.createElement(tag);
    for (const k in attrs || {}) e.setAttribute(k, attrs[k]);
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }
  function svg(tag, attrs, text) {
    const e = document.createElementNS(SVGNS, tag);
    for (const k in attrs || {}) e.setAttribute(k, attrs[k]);
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function pct(v) { return v === undefined ? "–" : v.toFixed(0) + "%"; }
  function bytes(n) {
    if (!n) return "–";
    const u = ["B", "K", "M", "G", "T"]; let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return n.toFixed(i > 2 ? 1 : 0) + u[i];
  }
  function dur(s) {
    if (!s) return "–";
    const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600);
    return d ? d + "d " + h + "h" : h + "h " + Math.floor((s % 3600) / 60) + "m";
  }
  function level(v, warn, bad) { return v === undefined ? "unknown" : v >= bad ? "down" : v >= warn ? "warn" : "ok"; }
  function fillTable(id, rows) {
    const tb = document.querySelector("#" + id + " tbody");
    tb.replaceChildren();
    if (!rows.length) {
      const tr = el("tr"); const td = el("td", {colspan: 13, class: "muted"}, "No data (yet).");
      tr.appendChild(td); tb.appendChild(tr); return;
    }
    rows.forEach(cells => {
      const tr = el("tr");
      cells.forEach(c => {
        const td = el("td");
        if (c && typeof c === "object" && c.trunc) {
          td.appendChild(el("span", {class: "trunc", title: c.t}, c.t));
        } else if (c && typeof c === "object") { td.appendChild(el("span", Object.assign({class: "pill " + c.cls}, c.title ? {title: c.title} : {}), c.t)); }
        else td.textContent = c === undefined || c === null ? "–" : c;
        tr.appendChild(td);
      });
      tb.appendChild(tr);
    });
  }
  const badge = (t, cls) => ({t: t, cls: cls});

  function hostState(info) {
    if (!info) return "unknown";
    if (!info.reachable) return "down";
    const worst = Math.max(info.mem_used_pct || 0, info.disk_used_pct || 0);
    if (worst >= 90 || info.swarm !== "active") return "warn";
    return "ok";
  }

  function drawMap(d) {
    const map = document.getElementById("map");
    map.replaceChildren();
    const hosts = d.hosts, st = d.status || {hosts: {}, gluster: {}};
    if (!hosts.length) return;
    const W = Math.max(720, hosts.length * 200 + 40), boxW = 170, boxH = 106;
    const H = d.config.gluster ? 414 : 304;
    const s = svg("svg", {viewBox: "0 0 " + W + " " + H, class: "netmap", role: "img",
                          "aria-label": "Network map"});
    const gap = (W - hosts.length * boxW) / (hosts.length + 1);
    const busY = 110, hostY = 150;

    // uplink / LAN bus
    s.appendChild(svg("rect", {x: W / 2 - 70, y: 14, width: 140, height: 36, rx: 8, class: "node lan"}));
    s.appendChild(svg("text", {x: W / 2, y: 37, class: "lbl c"}, "LAN / gateway"));
    s.appendChild(svg("line", {x1: W / 2, y1: 50, x2: W / 2, y2: busY, class: "wire"}));
    s.appendChild(svg("line", {x1: gap / 2, y1: busY, x2: W - gap / 2, y2: busY, class: "wire bus"}));

    const vips = d.config.vips || [], held = st.vips || {};
    vips.forEach((v, i) => {
      const holder = held[v.vip];
      s.appendChild(svg("text", {x: W / 2 + 80, y: 22 + i * 14, class: "lbl vip"},
        "VIP " + v.vip + (holder ? " → " + holder : " (nobody!)")));
    });
    const heldBy = {};
    Object.keys(held).forEach(ip => { if (held[ip]) (heldBy[held[ip]] = heldBy[held[ip]] || []).push(ip.split(".").pop()); });

    const pos = {};
    hosts.forEach((h, i) => {
      const x = gap + i * (boxW + gap), info = st.hosts[h.id] || st.hosts[String(h.id)];
      const state = hostState(info);
      pos[h.id] = x + boxW / 2;
      s.appendChild(svg("line", {x1: x + boxW / 2, y1: busY, x2: x + boxW / 2, y2: hostY, class: "wire " + state}));
      const g = svg("g", {class: "host " + state});
      const title = svg("title", {}, h.name + " " + h.ip + " " + state + (info && info.error ? "\n" + info.error : ""));
      g.appendChild(title);
      g.appendChild(svg("rect", {x: x, y: hostY, width: boxW, height: boxH, rx: 10, class: "node " + state}));
      // Line 1: name (shortened to fit; full name in the tooltip). Line 2: IP.
      // Line 3: role + VIP badges, so nothing ever sits on top of the name or IP.
      // Long names (CP-DOCKER-SWARM-01) get squeezed to the card width, never cut: the
      // distinguishing bit is usually at the end.
      const nameAttrs = {x: x + 12, y: hostY + 22, class: "lbl b"};
      if (h.name.length > 16) { nameAttrs.textLength = boxW - 24; nameAttrs.lengthAdjust = "spacingAndGlyphs"; }
      g.appendChild(svg("text", nameAttrs, h.name));
      g.appendChild(svg("text", {x: x + 12, y: hostY + 40, class: "lbl m"}, h.ip));
      g.appendChild(svg("text", {x: x + 12, y: hostY + 58, class: "lbl tag role-" + h.role},
        h.role === "manager" ? "MGR" : "WRK"));
      if (heldBy[h.name]) g.appendChild(svg("text", {x: x + 48, y: hostY + 58, class: "lbl tag vip"},
        "VIP ." + heldBy[h.name].join(" .")));
      // mini bars: cpu(load/cores), ram, disk
      const bars = [
        ["CPU", info && info.load && info.cpus ? Math.min(100, 100 * info.load[0] / info.cpus) : undefined],
        ["RAM", info && info.mem_used_pct], ["DSK", info && info.disk_used_pct]];
      bars.forEach((b, j) => {
        const by = hostY + 68 + j * 11;
        g.appendChild(svg("text", {x: x + 12, y: by + 7, class: "lbl xs"}, b[0]));
        g.appendChild(svg("rect", {x: x + 40, y: by, width: boxW - 56, height: 7, rx: 3, class: "bar bg"}));
        if (b[1] !== undefined)
          g.appendChild(svg("rect", {x: x + 40, y: by, width: (boxW - 56) * b[1] / 100, height: 7, rx: 3,
                                     class: "bar " + level(b[1], 75, 90)}));
      });
      s.appendChild(g);
    });

    if (d.config.gluster) {
      const vols = (d.config.volumes && d.config.volumes.length) ? d.config.volumes : [d.config.volume];
      const vs = (st.gluster || {}).volstatus || {};
      const gy = 324, bricks = [].concat(...vols.map(v => vs[v] || []));
      const bricksByIp = {};
      bricks.forEach(b => { const k = b.brick.split(":")[0]; bricksByIp[k] = (bricksByIp[k] !== false) && b.online; });
      const glState = d.summary.gluster;
      s.appendChild(svg("rect", {x: W / 2 - 110, y: gy + 30, width: 220, height: 40, rx: 20, class: "node gl " + glState}));
      s.appendChild(svg("text", {x: W / 2, y: gy + 55, class: "lbl c"}, "Gluster " + vols.join(" + ")));
      hosts.filter(h => h.gluster).forEach(h => {
        const on = bricksByIp[h.ip] !== undefined ? bricksByIp[h.ip] :
                   bricksByIp[h.name] !== undefined ? bricksByIp[h.name] :
                   bricks.some(b => b.brick.toLowerCase().startsWith(h.name.toLowerCase() + ":"));
        const cls = bricks.length ? (on ? "ok" : "down") : "unknown";
        s.appendChild(svg("line", {x1: pos[h.id], y1: hostY + boxH, x2: W / 2, y2: gy + 30, class: "wire dash " + cls}));
      });
    }
    map.appendChild(s);

    const chips = document.getElementById("netchips");
    chips.replaceChildren();
    (d.config.networks || []).forEach(n => chips.appendChild(el("span", {class: "pill"}, "overlay " + n.name + (n.subnet ? " " + n.subnet : ""))));
    (d.config.macvlans || []).forEach(m => chips.appendChild(el("span", {class: "pill mac"}, "macvlan " + m.name + " " + m.subnet + " on " + m.parent)));
    (d.config.vrfs || []).forEach(v => chips.appendChild(el("span", {class: "pill vrf"}, "VRF " + v.name + " table " + v.table + " [" + (v.interfaces || []).join(" ") + "]")));
  }

  function render(d) {
    document.querySelectorAll("#summary .tile").forEach(t => {
      const v = d.summary[t.dataset.k];
      t.className = "tile " + v;
      t.querySelector(".dot").className = "dot " + v;
      t.querySelector(".v").textContent = v;
    });
    const st = d.status;
    document.getElementById("age").textContent = st
      ? "polled " + Math.round(Date.now() / 1000 - st.ts) + "s ago" : "never polled (needs SSH creds + hosts)";
    drawMap(d);
    if (!st) return;

    const sw = st.swarm || {};
    fillTable("nodes", (sw.nodes || []).map(n => [
      n.Hostname, badge(n.Status, n.Status === "Ready" ? "ok" : "down"), n.Availability,
      n.ManagerStatus ? badge(n.ManagerStatus, n.ManagerStatus === "Unreachable" ? "down" : "ok") : "worker",
      n.EngineVersion]));
    fillTable("services", (sw.services || []).map(s => {
      const [run, want] = (s.Replicas || "0/0").split(" ")[0].split("/").map(Number);
      return [s.Name, s.Mode, badge(s.Replicas, run >= want ? "ok" : (run ? "warn" : "down")),
              {t: s.Image, trunc: true}];
    }));

    const gl = st.gluster || {};
    const vols = (d.config.volumes && d.config.volumes.length) ? d.config.volumes : [d.config.volume];
    const found = (gl.volumes || []).filter(v => vols.includes(v.name));
    const heal = gl.heal || {};
    document.getElementById("glmeta").textContent = found.length
      ? found.map(v => v.name + " · " + v.type + " · " + v.status + " · heal pending: " +
          (heal[v.name] ?? (vols.length === 1 ? gl.heal_pending : undefined) ?? "–")).join("  |  ") + " · via " + gl.source
      : (d.config.gluster ? "Volume not found (yet)." : "Gluster disabled for this client.");
    fillTable("bricks", [].concat(...vols.map(vn => ((gl.volstatus || {})[vn] || []).map(b =>
      [(vols.length > 1 ? vn + " " : "") + b.brick, badge(b.online ? "online" : "OFFLINE", b.online ? "ok" : "down")]))));
    const stor = st.storage || {};
    fillTable("capacity", (d.config.mounts || []).map(m => {
      const z = stor[m.mount];
      if (!z) return [m.volume || "–", m.mount, "–", "–", badge("not mounted / no data", "warn")];
      const p = 100 * z.used / z.total;
      return [m.volume || "–", m.mount, bytes(z.used) + " of " + bytes(z.total), bytes(z.avail) + " free",
              badge(pct(p) + " used", level(p, 80, 92))];
    }));
    // Volumes whose bricks sit on the same filesystem report the same df: that's one disk, not two.
    const seen = {}, shared = [];
    (d.config.mounts || []).forEach(m => {
      const z = stor[m.mount]; if (!z) return;
      const k = z.total + "/" + z.used;
      if (seen[k]) shared.push([seen[k], m.volume || m.mount]); else seen[k] = m.volume || m.mount;
    });
    document.getElementById("capnote").textContent = shared.length
      ? shared.map(p => p[0] + " and " + p[1]).join("; ") + " keep their bricks on the same disk, so they show the " +
        "same size and share that free space. It's one pool, not double the room."
      : "";
    if (document.getElementById("vips")) {
      const held = st.vips || {};
      fillTable("vips", (d.config.vips || []).map(v => [v.vip, v.label || "–",
        held[v.vip] ? badge(held[v.vip], "ok") : badge("nobody holds it", "down")]));
    }
    fillTable("peers", (gl.peers || []).map(p => [p.hostname, badge(p.state || (p.connected ? "connected" : "disconnected"), p.connected ? "ok" : "down")]));

    fillTable("hoststbl", d.hosts.map(h => {
      const i = st.hosts[h.id] || st.hosts[String(h.id)] || {};
      if (!i.reachable) return [h.name + " (" + h.ip + ")", h.role, badge("unreachable", "down"), i.error || "–"];
      const cpu = i.load && i.cpus ? 100 * i.load[0] / i.cpus : undefined;
      return [h.name + " (" + h.ip + ")", h.role, badge("ok", "ok"), (i.load || []).join(" "),
        badge(pct(cpu) + " of " + i.cpus, level(cpu, 75, 100)),
        badge(pct(i.mem_used_pct) + " of " + bytes(i.mem_total), level(i.mem_used_pct, 80, 92)),
        badge(pct(i.disk_used_pct) + " of " + bytes(i.disk_total), level(i.disk_used_pct, 80, 92)),
        h.gluster || i.gluster_mounted !== undefined ? badge(i.gluster_mounted ? "mounted" :
          "NOT mounted: " + Object.keys(i.mounts || {}).filter(m => !i.mounts[m]).join(" "), i.gluster_mounted ? "ok" : "warn") : "–",
        h.gluster && i.brick_disk ? badge(pct(100 * i.brick_disk.used / i.brick_disk.total) + " of " + bytes(i.brick_disk.total),
          level(100 * i.brick_disk.used / i.brick_disk.total, 80, 92)) : "–",
        i.glusterd ? badge(i.glusterd, i.glusterd === "active" ? "ok" : "warn") : "–",
        i.keepalived ? badge(i.keepalived, i.keepalived === "active" ? "ok" : "warn") : "–",
        selfheal(i, d.config),
        dur(i.uptime_s)];
    }));
  }

  function selfheal(i, cfg) {
    if (i.selfheal === "active") {
      const b = badge("on", "ok");
      if (i.heal_last) b.title = "Last fix: " + i.heal_last;
      return b;
    }
    if (!cfg.self_heal || cfg.imported) return "–";
    return badge(i.selfheal ? "off" : "not installed", "warn");
  }

  function load() {
    fetch(SB.statusUrl, {credentials: "same-origin"}).then(r => r.json()).then(render).catch(() => {});
  }
  document.getElementById("refresh").addEventListener("click", e => {
    e.target.disabled = true; e.target.textContent = "Polling…";
    fetch(SB.refreshUrl, {method: "POST", credentials: "same-origin", headers: {"X-CSRFToken": csrf}})
      .then(r => r.json()).then(render).finally(() => { e.target.disabled = false; e.target.textContent = "Refresh now"; });
  });
  load();
  setInterval(load, 10000);
})();
