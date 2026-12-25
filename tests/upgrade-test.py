#!/usr/bin/env python3
"""Upgrade test: a bootstrap data directory made by an older release keeps working with the current code.

The older release is initialised (siemctl init) and nodes register and report with it, mid-install. Then the
current code opens the same data directory with the same vault passphrase and must: unlock the vault, keep
the nodes, their tokens and their progress, accept their next reports, accept a new node, serve the web API
and the topology, and keep every secret readable.
Usage: python3 tests/upgrade-test.py /path/to/old/checkout   (for example a git worktree of the previous release tag)
"""
import base64
import json
import os
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OLD = Path(sys.argv[1]).resolve()
results = []


def check(name, cond, detail=""):
    results.append(bool(cond))
    print(("PASS  " if cond else "FAIL  ") + name + (f"  ({detail})" if detail and not cond else ""))


tmp = Path(tempfile.mkdtemp(prefix="upgrade-"))
data = tmp / "data"
pp = secrets.token_urlsafe(18)
(tmp / "pp").write_text(pp)
out = subprocess.run([sys.executable, str(OLD / "server/siemctl"), "--data", str(data), "init", "--yes",
                      "--url", "https://10.0.0.5:8443", "--preset", "small", "--passphrase-file", str(tmp / "pp")],
                     capture_output=True, text=True)
check("older release initialises", out.returncode == 0, out.stderr[-300:])
install_pw = out.stdout.split("INSTALL PASSWORD")[1].splitlines()[1].strip()
admin_pw = [ln.split("password")[1].strip() for ln in out.stdout.splitlines() if "Admin (full access)" in ln][0]

# phase 1: the older code, nodes mid-install
old_env = {**os.environ, "PYTHONPATH": str(OLD / "server")}
phase1 = r'''
import json, sys
from pathlib import Path
from fastapi.testclient import TestClient
from siem_bootstrap.app import create_app
data, pp, install_pw = sys.argv[1:4]
app = create_app(Path(data), background=False, passphrase=pp)
c = TestClient(app, base_url="https://testserver")
out = []
for i, role in enumerate(["wazuh-indexer", "kafka"]):
    r = c.post("/api/v1/register", json={"hostname": f"old-{i}", "ip": f"10.8.0.{i + 10}", "roles": [role]},
               headers={"X-Install-Token": install_pw})
    j = r.json()
    if "node_token" not in j:
        sys.exit(f"register {role}: {r.status_code} {r.text[:200]}")
    nh = {"Authorization": "Bearer " + j["node_token"]}
    c.post(f"/api/v1/nodes/{j['node_id']}/events", json={"role": role, "status": "installing", "step": "packages", "progress": 40}, headers=nh)
    c.put("/api/v1/kv/" + role + "/old-fact", json={"value": "kept"}, headers={**nh, "X-Node-Id": j["node_id"]})
    out.append({"node_id": j["node_id"], "token": j["node_token"], "role": role})
print(json.dumps(out))
'''
r = subprocess.run([sys.executable, "-c", phase1, str(data), pp, install_pw], capture_output=True, text=True, env=old_env)
check("nodes register with the older release", r.returncode == 0, r.stderr[-300:])
nodes = json.loads(r.stdout.strip().splitlines()[-1]) if r.returncode == 0 else []

# phase 2: the current code on the same data
sys.path.insert(0, str(ROOT / "server"))
from fastapi.testclient import TestClient  # noqa: E402
from siem_bootstrap.app import create_app  # noqa: E402
from siem_bootstrap.db import DB  # noqa: E402

admin_user = DB(data / "state.db").meta_get("admin_username")
try:
    app = create_app(data, background=False, passphrase=pp)
    ok = True
except Exception as e:  # noqa: BLE001
    ok, app = False, None
    print("   ", repr(e)[:300])
check("current code opens the older data directory and unlocks the vault", ok)
if not app:
    sys.exit(1)
c = TestClient(app, base_url="https://testserver")
admin = {"Authorization": "Basic " + base64.b64encode(f"{admin_user}:{admin_pw}".encode()).decode()}
st = c.get("/ui/api/state", headers=admin)
check("cluster state served", st.status_code == 200, st.text[:200])
names = {n["hostname"] for n in st.json().get("nodes", [])} if st.status_code == 200 else set()
check("registered nodes kept", {"old-0", "old-1"} <= names, str(names))
for n in nodes:
    nh = {"Authorization": "Bearer " + n["token"]}
    r1 = c.post(f"/api/v1/nodes/{n['node_id']}/events", json={"role": n["role"], "status": "installed", "progress": 100}, headers=nh)
    r2 = c.post(f"/api/v1/nodes/{n['node_id']}/health", json={"role": n["role"], "checks": [{"name": "up", "ok": True}]}, headers=nh)
    check(f"node {n['role']} keeps its token and reports to the new code", r1.status_code == 200 and r2.status_code == 200,
          f"{r1.status_code} {r2.status_code}")
r = c.get("/api/v1/kv/kafka/old-fact", headers={"Authorization": "Bearer " + nodes[1]["token"], "X-Node-Id": nodes[1]["node_id"]})
check("facts published before the upgrade are kept", r.status_code == 200 and "kept" in r.text, r.text[:120])
r = c.post("/api/v1/register", json={"hostname": "new-0", "ip": "10.8.0.30", "roles": ["kafka"]},
           headers={"X-Install-Token": install_pw})
check("a new node registers after the upgrade", r.status_code == 200, r.text[:200])
check("topology served for an older plan", c.get("/ui/api/topology", headers=admin).status_code == 200)
check("tools catalogue served", c.get("/ui/api/catalogue", headers=admin).status_code == 200)
o = c.get("/ui/api/design/options", headers=admin).json()
check("an older cluster stays on Wazuh 4.14 and cannot be switched once a Wazuh node registered",
      o.get("wazuh_major") == "4.14" and o.get("wazuh_major_locked") is True, str({k: o.get(k) for k in ("wazuh_major", "wazuh_major_locked")}))
r = c.post("/ui/api/design/options", headers=admin, json={"wazuh_major": "5.0"})
check("switching that cluster to Wazuh 5.0 is refused", r.status_code == 409, f"{r.status_code} {r.text[:120]}")
db = DB(data / "state.db")
names = [s["name"] for s in db.q("SELECT name FROM secrets")]
readable = all(app.state.db.secret_get(n) is not None for n in names) if hasattr(app.state, "db") else False
check(f"all {len(names)} secrets still decrypt", names and readable)
print(f"upgrade: {sum(results)} passed, {len(results) - sum(results)} failed")
sys.exit(0 if all(results) else 1)
