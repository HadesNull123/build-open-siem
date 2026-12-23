#!/usr/bin/env python3
"""Adding modules to a cluster months after the bootstrap server was deleted, and the port exposure rules.

In process (FastAPI TestClient, no network, no real host):
  1. a small cluster is installed (machines simulated through the node API), finished and handed over,
  2. 'siemctl restore' starts a new bootstrap server from the encrypted handover package,
  3. the restored server keeps the CA, secrets, machines and discovery facts, records the Wazuh version running
     now, refuses core roles that need their project's own join procedure, accepts new modules,
  4. new machines get the live Wazuh version; installed machines can refresh; 'expansion' says which ones,
  5. the UFW and nftables rules built from the port classes open each port only to the right network.
Usage: python3 tests/expansion-test.py"""
import base64
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "server"))
from fastapi.testclient import TestClient  # noqa: E402
from siem_bootstrap import restore  # noqa: E402
from siem_bootstrap.app import create_app  # noqa: E402
from siem_bootstrap.db import DB  # noqa: E402

PASS1, PASS2, PKG_PASS = "first-vault-passphrase-1", "second-vault-passphrase-2", "handover-package-passphrase"
results = []


def check(name, cond, detail=""):
    results.append((bool(cond), name, detail))
    print(("PASS " if cond else "FAIL ") + name + (f"  ({detail})" if detail and not cond else ""))


def siemctl(*args):
    return subprocess.run([sys.executable, str(ROOT / "server/siemctl"), *args], capture_output=True, text=True)


def creds(out):
    user = [ln.split("user")[1].split()[0] for ln in out.splitlines() if "Admin (full access)" in ln][0]
    pw = [ln.split("password")[1].strip() for ln in out.splitlines() if "Admin (full access)" in ln][0]
    inst = out.split("INSTALL PASSWORD")[1].splitlines()[1].strip()
    return user, pw, inst


tmp = Path(tempfile.mkdtemp())
(tmp / "p1").write_text(PASS1)
(tmp / "p2").write_text(PASS2)
(tmp / "pkgpass").write_text(PKG_PASS)
plan = {"roles": {"wazuh-indexer": 1, "wazuh-server": 1, "wazuh-dashboard": 1, "kafka": 1, "log-pipeline": 1,
                  "monitoring": 1},
        "options": {"trusted_cidr": "10.0.0.0/8", "cluster_cidr": "10.20.0.0/24", "admin_cidr": "10.30.0.0/24",
                    "agent_on_all_nodes": False, "bootstrap_port_checks": False}}
(tmp / "plan.json").write_text(json.dumps(plan))
out = siemctl("--data", str(tmp / "d1"), "init", "--yes", "--url", "https://10.20.0.5:8443", "--name", "exp",
              "--plan", str(tmp / "plan.json"), "--passphrase-file", str(tmp / "p1"))
check("1. init a small cluster", out.returncode == 0, out.stderr[-300:])
user, pw, install_pw = creds(out.stdout)
app = create_app(tmp / "d1", background=False, passphrase=PASS1)
c = TestClient(app, base_url="https://testserver")
admin = {"Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()}
INST = {"X-Install-Token": install_pw}


def install(client, host, ip, roles, inst, harden=True):
    r = client.post("/api/v1/register", json={"hostname": host, "ip": ip, "roles": roles,
                                              "hardening": {"enabled": harden}, "log_shipping": {"enabled": False}},
                    headers=inst)
    return r


def finish(client, reg, kv=None):
    h = {"Authorization": f"Bearer {reg['node_token']}", "X-Node-Id": reg["node_id"]}
    for k, v in (kv or {}).items():
        client.put(f"/api/v1/kv/{k}", json={"value": v}, headers=h)
    for role in reg["roles"]:
        client.post(f"/api/v1/nodes/{reg['node_id']}/events", json={"role": role, "status": "installed"}, headers=h)
        client.post(f"/api/v1/nodes/{reg['node_id']}/health", json={"role": role, "checks": [{"name": "ok", "ok": True}]},
                    headers=h)
    return client.post(f"/api/v1/nodes/{reg['node_id']}/finalized", headers=h)


r1 = install(c, "core1", "10.20.0.11", ["wazuh-indexer", "wazuh-server", "wazuh-dashboard"], INST)
r2 = install(c, "queue1", "10.20.0.12", ["kafka", "log-pipeline"], INST)
r3 = install(c, "mon1", "10.20.0.13", ["monitoring"], INST)
check("machines register", all(r.status_code == 200 for r in (r1, r2, r3)), " ".join(r.text[:120] for r in (r1, r2, r3)))
n1, n2, n3 = r1.json(), r2.json(), r3.json()

# ---- port classes given to the machines
pc1, pc2, pc3 = n1["port_classes"], n2["port_classes"], n3["port_classes"]
check("manager: 514 closed on the queue path (logs come through the spool)", 514 not in n1["open_ports"]
      and n1["manager_syslog"] is False, str(pc1))
check("manager: agents 1514/1515 are intake, API 55000 and cluster 1516 are cluster-only",
      {1514, 1515} <= set(pc1["intake"]) and {55000, 1516, 9200, 9300} <= set(pc1["cluster"]), str(pc1))
check("dashboard 443 is an admin port", 443 in pc1["admin"], str(pc1))
check("Kafka 9092/9093 and Vector metrics 9598 are cluster-only, syslog TLS 6514 is intake",
      {9092, 9093, 9598} <= set(pc2["cluster"]) and pc2["intake"] == [6514], str(pc2))
check("Prometheus 9090 (loopback) is never opened, Grafana 3000 is admin", 9090 not in n3["open_ports"]
      and pc3["admin"] == [3000], str(pc3))

for reg, kv in ((n1, {"wazuh/server/wazuh-1/ready": "10.20.0.11", "wazuh/cluster_started": "x"}),
                (n2, {"kafka/bootstrap": "10.20.0.12:9092", "forwarder/vector-1/ready": "10.20.0.12:6514"}), (n3, {})):
    finish(c, reg, kv)
st = c.get("/ui/api/state", headers=admin).json()
check("cluster COMPLETE and every machine finished", st["state"] == "COMPLETE" and all(n["finalized_at"] for n in st["nodes"]),
      st["state"])
r = c.post("/ui/api/decommission/package", json={"passphrase": PKG_PASS}, headers=admin)
check("2. handover package exported", r.status_code == 200 and r.content[:8] == b"Salted__")
(tmp / "handover.enc").write_bytes(r.content)
files = restore.read_package(r.content, PKG_PASS)
check("package carries discovery facts and the wizard state", "kv.json" in files and "design.json" in files)
try:
    restore.read_package(r.content, "wrong-passphrase-xxxx")
    check("wrong package passphrase refused", False)
except ValueError as e:
    check("wrong package passphrase refused", "passphrase" in str(e), str(e))
ca1 = (tmp / "d1/pki/ca.crt").read_bytes()
enroll1 = DB(tmp / "d1/state.db", key=app.state.db.key).secret_get("common/wazuh_enrollment_password")

# ---- live version probe (fake manager API)
def fake_http(method, url, headers=None, body=None, ca_pem=""):
    if url.endswith("/security/user/authenticate"):
        return (200, b'{"data":{"token":"t"}}') if headers["Authorization"] == "Basic " + base64.b64encode(b"wazuh:pw").decode() \
            else (401, b"{}")
    return 200, b'{"data":{"api_version":"v4.14.20"}}'


ver, how = restore.probe_wazuh_version(["10.20.0.11"], "wazuh", "pw", "", http=fake_http)
check("Wazuh version read from the manager API", ver == "4.14.20", f"{ver} {how}")
ver, how = restore.probe_wazuh_version(["10.20.0.11"], "wazuh", "bad", "", http=fake_http)
check("wrong API password: no version, reason given", ver == "" and "refused" in how, how)

# ---- restore
out = siemctl("--data", str(tmp / "d2"), "restore", "--package", str(tmp / "handover.enc"), "--package-passphrase-file",
              str(tmp / "pkgpass"), "--passphrase-file", str(tmp / "p2"), "--url", "https://10.20.0.6:8443",
              "--wazuh-version", "4.14.20", "--yes")
check("3. siemctl restore from the package", out.returncode == 0, (out.stderr or out.stdout)[-400:])
user2, pw2, install2 = creds(out.stdout)
check("new install password and new admin account", install2 != install_pw and pw2 != pw)
check("same cluster CA", (tmp / "d2/pki/ca.crt").read_bytes() == ca1)
app2 = create_app(tmp / "d2", background=False, passphrase=PASS2)
c2 = TestClient(app2, base_url="https://testserver")
admin2 = {"Authorization": "Basic " + base64.b64encode(f"{user2}:{pw2}".encode()).decode()}
INST2 = {"X-Install-Token": install2}
check("same agent enrollment password", app2.state.db.secret_get("common/wazuh_enrollment_password") == enroll1)
st = c2.get("/ui/api/state", headers=admin2).json()
check("installed machines restored, finished, cluster COMPLETE", len(st["nodes"]) == 3 and st["state"] == "COMPLETE"
      and all(n["finalized_at"] for n in st["nodes"]), st["state"])
check("old install password refused by the new server", c2.get("/api/v1/plan", headers=INST).status_code in (401, 403))
x = c2.get("/ui/api/expansion", headers=admin2).json()
check("live Wazuh version recorded", x["live_versions"].get("wazuh") == "4.14.20" and x["restored_from"]["cluster"] == "exp", str(x))
check("nothing to refresh before new machines", x["refresh"] == [])

r = c2.post("/ui/api/design/options", json={"admin_cidr": "10.31.0.0/24"}, headers=admin2)
check("network option changed through the API", r.status_code == 200 and r.json()["admin_cidr"] == "10.31.0.0/24", r.text[:200])
r = c2.post("/ui/api/design/options", json={"cluster_cidr": "not-a-network"}, headers=admin2)
check("invalid network refused", r.status_code == 400)
r = c2.post("/ui/api/design/options", json={"wazuh_version": "5.0.0-beta"}, headers=admin2)
check("invalid Wazuh version refused", r.status_code == 400)
c2.post("/ui/api/design/options", json={"admin_cidr": "10.30.0.0/24"}, headers=admin2)
out = siemctl("--data", str(tmp / "d3"), "init", "--yes", "--url", "https://10.20.0.7:8443", "--preset", "lab",
              "--package", "minimal", "--trusted-cidr", "10.0.0.0/8", "--cluster-cidr", "10.20.0.0/24",
              "--admin-cidr", "10.30.0.1/24", "--passphrase-file", str(tmp / "p1"))
o3 = json.loads((tmp / "d3/plan.json").read_text())["options"] if out.returncode == 0 else {}
check("init takes the three networks", o3.get("cluster_cidr") == "10.20.0.0/24" and o3.get("admin_cidr") == "10.30.0.0/24",
      out.stderr[-200:] + str(o3))

# core roles stay closed, modules open
r = install(c2, "kafka2", "10.20.0.21", ["kafka"], INST2)
check("a new Kafka broker is refused with the reason", r.status_code == 409, r.text[:160])
d = c2.post("/ui/api/design/stage/modules/unlock", headers=admin2).json()
c2.post("/ui/api/design/counts", json={"misp": 1}, headers=admin2)
r = c2.post("/ui/api/design/stage/modules/lock", headers=admin2)
check("modules stage locks with MISP added", r.status_code == 200, r.text[:200])
r = c2.post("/ui/api/design/apply", headers=admin2)
check("plan applied with MISP", r.status_code == 200, r.text[:200])
c2.post("/ui/api/design/stage/core/unlock", headers=admin2)
c2.post("/ui/api/design/counts", json={"wazuh-server": 2}, headers=admin2)
for s in ("core", "queue", "ha", "modules"):
    c2.post(f"/ui/api/design/stage/{s}/lock", headers=admin2)
r = c2.post("/ui/api/design/apply", headers=admin2)
check("a second manager cannot be added to the restored plan", r.status_code == 409, r.text[:200])
c2.post("/ui/api/design/stage/core/unlock", headers=admin2)
c2.post("/ui/api/design/counts", json={"wazuh-server": 1}, headers=admin2)
for s in ("core", "queue", "ha", "modules"):
    c2.post(f"/ui/api/design/stage/{s}/lock", headers=admin2)
c2.post("/ui/api/design/apply", headers=admin2)

# ---- new machine
r = install(c2, "misp1", "10.20.0.31", ["misp"], INST2)
check("4. a new MISP machine registers", r.status_code == 200, r.text[:200])
n4 = r.json()
check("the new machine gets the live Wazuh version", n4["options"]["live_versions"].get("wazuh") == "4.14.20")
h4 = {"Authorization": f"Bearer {n4['node_token']}", "X-Node-Id": n4["node_id"]}
cl = c2.get("/api/v1/cluster", headers=h4).json()
check("the new machine sees the installed machines", {"core1", "queue1", "mon1"} <= {n["hostname"] for n in cl["nodes"]})
kv = c2.get("/api/v1/kv/kafka/bootstrap", headers=h4)
check("discovery facts restored (Kafka address)", kv.status_code == 200 and kv.json()["value"] == "10.20.0.12:9092")
x = c2.get("/ui/api/expansion", headers=admin2).json()
why = {r["hostname"]: r["why"] for r in x["refresh"]}
check("expansion: the manager must wire in MISP", any("misp" in w for w in why.get("core1", [])), str(why))
check("expansion: Prometheus must scrape the new machine", any("misp1" in w for w in why.get("mon1", [])), str(why))
check("expansion: Kafka needs no change for a MISP machine", "queue1" not in why, str(why))

# ---- refresh of an installed machine
r = install(c2, "core1", "10.20.0.11", ["wazuh-indexer", "wazuh-server", "wazuh-dashboard"], INST2)
check("an installed machine registers again for --refresh", r.status_code == 200, r.text[:200])
nr = r.json()
st = c2.get("/ui/api/state", headers=admin2).json()
check("it is active again until it finishes", not [n for n in st["nodes"] if n["hostname"] == "core1"][0]["finalized_at"])
check("it keeps its role names", nr["roles"]["wazuh-server"]["name"] == "wazuh-1")
check("refreshed manager now learns that MISP is planned", c2.get("/api/v1/cluster", headers={
    "Authorization": f"Bearer {nr['node_token']}", "X-Node-Id": nr["node_id"]}).json()["plan_roles"].get("misp") == 1)

# ---- package made before 0.3.0 (no kv.json): facts rebuilt
state = json.loads(files["state.json"])
kv = restore.synth_kv(state, json.loads(files["inventory.json"]))
check("old package: facts rebuilt from the machines", kv.get("kafka/bootstrap") == "10.20.0.12:9092"
      and kv.get("wazuh/server/wazuh-1/ready") == "10.20.0.11" and kv.get("forwarder/vector-1/ready") == "10.20.0.12:6514",
      json.dumps(kv)[:300])

# ---- 5. firewall rules from the port classes (the Python inside the role scripts, run on a sample node.json)
def heredoc(script, func):
    body = Path(ROOT / "node/roles" / script).read_text()
    start = body.index(func)
    m = re.search(r"<<'PY'\n(.*?)\nPY\n", body[start:], re.S)
    return m.group(1)


node = dict(n1, my_ip="10.20.0.11", options=dict(n1["options"]))
(tmp / "node.json").write_text(json.dumps(node))
ufw = subprocess.run([sys.executable, "-c", heredoc("hardening.sh", "ufw_plan()"), str(tmp / "node.json"),
                      "https://10.20.0.6:8443", "22", "10.20.0.11:22 10.30.0.7:51515"], capture_output=True, text=True)
lines = ufw.stdout.splitlines()
check("UFW: SSH only from the admin net, the cluster, the bootstrap server and the open session",
      sorted(ln.split()[2] for ln in lines if ln.startswith("ssh")) ==
      sorted(["10.30.0.0/24", "10.20.0.0/24", "10.20.0.6/32", "10.30.0.7/32"]), ufw.stdout + ufw.stderr)
check("UFW: indexer 9200 only from the cluster network", "allow 9200/tcp 10.20.0.0/24 siem-cluster" in lines)
check("UFW: agents 1514 from the log sources", "allow 1514/tcp 10.0.0.0/8 siem-intake" in lines)
check("UFW: dashboard 443 from the admin network", "allow 443/tcp 10.30.0.0/24 siem-admin" in lines)
check("UFW: no rule for 514 on the queue path", not any(" 514/" in ln for ln in lines))
check("DOCKER-USER rules follow the same classes", "docker 443 10.30.0.0/24" in lines and "docker 9200 10.20.0.0/24" in lines)
node_noadmin = dict(node, options=dict(node["options"], admin_cidr="", cluster_cidr=""))
(tmp / "node2.json").write_text(json.dumps(node_noadmin))
ufw2 = subprocess.run([sys.executable, "-c", heredoc("hardening.sh", "ufw_plan()"), str(tmp / "node2.json"),
                       "https://10.20.0.6:8443", "22", ""], capture_output=True, text=True).stdout.splitlines()
check("UFW without admin/cluster networks: SSH from anywhere (no lock-out), others from trusted_cidr",
      "ssh 22 any" in ufw2 and "allow 9200/tcp 10.0.0.0/8 siem-cluster" in ufw2, "\n".join(ufw2))
cl_json = json.dumps({"nodes": [{"ip": "10.20.0.11"}, {"ip": "10.20.0.12"}]})
nft = subprocess.run([sys.executable, "-c", heredoc("firewall.sh", "fw_render()"), str(tmp / "node.json"),
                      "https://10.20.0.6:8443", cl_json, "22", ""], capture_output=True, text=True).stdout
check("nftables: cluster set includes cluster_cidr, so machines added later are allowed", "10.20.0.0/24" in
      nft.split("set cluster4")[1].split("}")[0], nft[:600])
check("nftables: same classes (9200 cluster, 1514 intake, 443 admin)",
      re.search(r"tcp dport \{[^}]*9200[^}]*\} ip saddr @cluster4", nft) and
      re.search(r"tcp dport \{[^}]*1514[^}]*\} ip saddr @intake4", nft) and
      re.search(r"tcp dport \{[^}]*443[^}]*\} ip saddr @admin4", nft), nft[:800])

ok = sum(1 for r in results if r[0])
print(f"\n{ok}/{len(results)} checks passed")
sys.exit(0 if ok == len(results) else 1)
