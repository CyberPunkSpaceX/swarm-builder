from app import builder, monitor

HOST_OUT = """LOAD 0.52 0.40 0.31
CPUS 4
MEM 8000000000 2000000000
DISK 100000000000 40000000000
UP 93784
SWARM active
MOUNT yes
GLUSTERD active
KEEPALIVED active
ADDR 127.0.0.1
ADDR 10.40.45.200
ADDR 10.40.45.210
"""

PEERS = """<?xml version="1.0"?><cliOutput><opRet>0</opRet><peerStatus>
<peer><uuid>a</uuid><hostname>10.40.45.201</hostname><connected>1</connected><stateStr>Peer in Cluster</stateStr></peer>
<peer><uuid>b</uuid><hostname>10.40.45.202</hostname><connected>0</connected><stateStr>Peer in Cluster</stateStr></peer>
</peerStatus></cliOutput>"""

VOLINFO = """<?xml version="1.0"?><cliOutput><volInfo><volumes><volume><name>gv0</name>
<statusStr>Started</statusStr><typeStr>Replicate</typeStr><bricks>
<brick uuid="x">10.40.45.200:/b<name>10.40.45.200:/b</name></brick>
<brick uuid="y">10.40.45.201:/b<name>10.40.45.201:/b</name></brick>
</bricks></volume><count>1</count></volumes></volInfo></cliOutput>"""

VOLSTATUS = """<?xml version="1.0"?><cliOutput><volStatus><volumes><volume><volName>gv0</volName>
<node><hostname>10.40.45.200</hostname><path>/b</path><status>1</status></node>
<node><hostname>10.40.45.201</hostname><path>/b</path><status>0</status></node>
<node><hostname>Self-heal Daemon</hostname><path>localhost</path><status>1</status></node>
</volume></volumes></volStatus></cliOutput>"""


def test_parse_host():
    r = monitor.parse_host(HOST_OUT)
    assert r["cpus"] == 4 and r["load"][0] == 0.52
    assert r["mem_used_pct"] == 75.0 and r["disk_used_pct"] == 60.0
    assert r["gluster_mounted"] and r["swarm"] == "active"
    assert "10.40.45.210" in r["addrs"]


def test_parse_gluster_xml():
    peers = monitor.parse_peers(PEERS)
    assert [p["connected"] for p in peers] == [True, False]
    vols = monitor.parse_volinfo(VOLINFO)
    assert vols[0]["name"] == "gv0" and vols[0]["bricks"] == ["10.40.45.200:/b", "10.40.45.201:/b"]
    st = monitor.parse_volstatus(VOLSTATUS)
    assert st["gv0"] == [{"brick": "10.40.45.200:/b", "online": True},
                         {"brick": "10.40.45.201:/b", "online": False}]


def test_garbage_xml_is_harmless():
    assert monitor.parse_peers("gluster: command not found") == []
    assert monitor.parse_volstatus("") == {}


def test_parse_heal():
    out = "Brick a:/b\nStatus: Connected\nNumber of entries: 3\n\nBrick b:/b\nNumber of entries: 0\n"
    assert monitor.parse_heal(out) == 3


def test_summarize():
    hosts = [{"id": 1, "role": "manager", "gluster": 1}, {"id": 2, "role": "manager", "gluster": 1}]
    cfg = builder.default_config()
    status = {"hosts": {1: {"reachable": True}, 2: {"reachable": False}},
              "swarm": {"nodes": [{"Status": "Ready", "ManagerStatus": "Leader"}]},
              "gluster": {"volstatus": {"gv0": [{"brick": "a:/b", "online": True}]}, "peers": []}}
    s = monitor.summarize(status, hosts, cfg)
    assert s == {"overall": "warn", "swarm": "ok", "gluster": "ok", "hosts": "warn", "vips": "off"}
    assert monitor.summarize(None, hosts, cfg)["overall"] == "unknown"
