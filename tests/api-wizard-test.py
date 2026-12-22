#!/usr/bin/env python3
"""API test of the setup wizard, brownfield, remote install guards, topology and decommission, in process
(FastAPI TestClient, no network, no real host). Usage: python3 tests/api-wizard-test.py"""
import base64
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "server"))
from fastapi.testclient import TestClient  # noqa: E402
from siem_bootstrap.app import create_app  # noqa: E402
from siem_bootstrap.db import DB  # noqa: E402

PASS = "wizard-test-passphrase-123"
results = []


def check(name, cond, detail=""):
    results.append((bool(cond), name, detail))
    print(("PASS " if cond else "FAIL ") + name + (f"  ({detail})" if detail and not cond else ""))


tmp = Path(tempfile.mkdtemp())
(tmp / "pp").write_text(PASS)
out = subprocess.run([sys.executable, str(ROOT / "server/siemctl"), "--data", str(tmp / "data"), "init", "--yes",
                      "--url", "https://10.0.0.5:8443", "--preset", "small", "--package", "minimal", "--wizard",
                      "--passphrase-file", str(tmp / "pp")], capture_output=True, text=True)
check("init in wizard mode", out.returncode == 0, out.stderr[-300:])
admin_user = DB(tmp / "data/state.db").meta_get("admin_username")
admin_pw = [ln.split("password")[1].strip() for ln in out.stdout.splitlines() if "Admin (full access)" in ln][0]
install_pw = out.stdout.split("INSTALL PASSWORD")[1].splitlines()[1].strip()
app = create_app(tmp / "data", background=False, passphrase=PASS)
c = TestClient(app, base_url="https://testserver")
auth = {"Authorization": "Basic " + base64.b64encode(f"{admin_user}:{admin_pw}".encode()).decode()}


def api(method, path, body=None, expect=200, headers=None):
    r = c.request(method, path, json=body, headers=headers or auth)
    if r.status_code != expect:
        print(f"   {method} {path} -> {r.status_code} {r.text[:300]}")
    return r


reg = {"hostname": "idx1", "ip": "10.0.0.11", "roles": ["wazuh-indexer"]}
r = c.post("/api/v1/register", json=reg, headers={"X-Install-Token": install_pw})
check("registration refused until the plan is applied", r.status_code == 409 and "wizard" in r.text)
d = api("GET", "/ui/api/design").json()
check("design starts open with 4 stages", [s["id"] for s in d["stages"]] == ["core", "queue", "ha", "modules"]
      and not any(d["locked"].values()))
check("queue stage cannot lock before core", api("POST", "/ui/api/design/stage/queue/lock", expect=409).status_code == 409)
check("2 indexers rejected", "quorum" in api("POST", "/ui/api/design/counts", {"wazuh-indexer": 2}).json()["stages"][0]["errors"][0])
api("POST", "/ui/api/design/counts", {"wazuh-indexer": 3, "wazuh-server": 2})
check("lock core", api("POST", "/ui/api/design/stage/core/lock").status_code == 200)
check("core counts frozen once locked", api("POST", "/ui/api/design/counts", {"wazuh-server": 3}, expect=409).status_code == 409)
check("2 brokers rejected", api("POST", "/ui/api/design/counts", {"kafka": 2}).json()["stages"][1]["errors"] != [])
api("POST", "/ui/api/design/counts", {"kafka": 3})
check("lock queue", api("POST", "/ui/api/design/stage/queue/lock").status_code == 200)
d = api("GET", "/ui/api/design").json()
spof_ids = [x["id"] for x in d["spofs"]]
check("HA stage lists the single dashboard", "wazuh-dashboard" in spof_ids, str(spof_ids))
check("HA lock refused while a SPOF is not accepted", api("POST", "/ui/api/design/stage/ha/lock", expect=409).status_code == 409)
api("POST", "/ui/api/design/spof", {"accept": spof_ids})
check("lock HA after accepting", api("POST", "/ui/api/design/stage/ha/lock").status_code == 200)
# packages
d = api("POST", "/ui/api/design/package", {"package": "full"}).json()
full_n = sum(1 for g in d["tools"] for t in g["tools"] if t["mode"] == "install")
d = api("POST", "/ui/api/design/package", {"package": "minimal"}).json()
min_tools = sorted(t["id"] for g in d["tools"] for t in g["tools"] if t["mode"] == "install")
check("minimal package = core + queue + archive + monitoring", min_tools == sorted(
    ["wazuh-indexer", "wazuh-server", "wazuh-dashboard", "kafka", "log-pipeline", "object-store", "monitoring"]), str(min_tools))
from siem_bootstrap import design as wz  # noqa: E402
expected_full = len(wz.module_roles()) + 6
check("full package installs every machine tool", full_n == expected_full, f"{full_n} of {expected_full}")
d = api("POST", "/ui/api/design/counts", {"misp": 1}).json()
check("custom: picking a tool switches to custom", d["package"] == "custom")
d = api("POST", "/ui/api/design/host-roles", {"roles": ["glpi-agent"]}).json()
check("custom: GLPI agent pulls in GLPI", d["counts"].get("glpi", 0) >= 1 and any("GLPI" in x for x in d.get("added", [])),
      str(d.get("added")))
warn = " ".join(d["stages"][3]["warnings"])
check("integration warning for MISP without the sensor", "MISP integrates with" in warn)
check("estimate present", d["estimate"]["count"] > 0 and d["estimate"]["machines"][0]["roles"])
# brownfield: existing Prometheus (not reachable here: the check must fail and block the lock)
api("POST", "/ui/api/design/existing/monitoring", {"params": {"prometheus_url": "http://127.0.0.1:9"}})
d = api("POST", "/ui/api/design/existing/monitoring/check").json()
check("existing component check fails when unreachable", d["checks"]["monitoring"]["ok"] is False)
check("modules lock refused until the existing check passes",
      api("POST", "/ui/api/design/stage/modules/lock", expect=409).status_code == 409)
s = api("GET", "/ui/api/design/existing/monitoring/settings").json()
check("settings for the existing Prometheus", any("scrape" in b["title"] for b in s["blocks"]))
api("POST", "/ui/api/design/existing/monitoring", {"enabled": False})
# brownfield secret goes to the vault, not to the design
api("POST", "/ui/api/design/existing/misp", {"params": {"url": "https://misp.example.invalid", "api_key": "SECRET-MISP-KEY-123"}})
raw = (tmp / "data/state.db").read_bytes()
check("brownfield secret not stored in clear in the DB", b"SECRET-MISP-KEY-123" not in raw)
check("brownfield secret not in the design", "SECRET-MISP-KEY-123" not in json.dumps(api("GET", "/ui/api/design").json()))
api("POST", "/ui/api/design/existing/misp", {"enabled": False})
api("POST", "/ui/api/design/counts", {"misp": 0})
api("POST", "/ui/api/design/host-roles", {"roles": []})
api("POST", "/ui/api/design/counts", {"glpi": 0})
check("lock modules", api("POST", "/ui/api/design/stage/modules/lock").status_code == 200)
r = api("POST", "/ui/api/design/apply")
check("apply the plan", r.status_code == 200 and r.json()["applied_at"])
plan = json.loads((tmp / "data/plan.json").read_text())
check("plan.json written from the design", plan["roles"].get("wazuh-server") == 2 and "wazuh-agent" in plan["open_roles"])
r = c.post("/api/v1/register", json=reg, headers={"X-Install-Token": install_pw})
check("registration accepted after apply", r.status_code == 200, r.text[:200])
check("unlock core unlocks later stages",
      not any(api("POST", "/ui/api/design/stage/core/unlock").json()["locked"].values()))
check("registration paused again while unlocked",
      c.post("/api/v1/register", json={**reg, "hostname": "idx2", "ip": "10.0.0.12"},
             headers={"X-Install-Token": install_pw}).status_code == 409)
for st in ("core", "queue", "ha", "modules"):
    api("POST", f"/ui/api/design/stage/{st}/lock")
api("POST", "/ui/api/design/apply")
# CSRF: a cookie session without the token is refused
lr = c.post("/ui/login", json={"username": admin_user, "password": admin_pw})
check("login sets the CSRF cookie", "siem_csrf" in lr.cookies)
r = c.post("/ui/api/design/stage/modules/unlock", headers={})
check("CSRF: cookie request without the header refused", r.status_code == 403)
r = c.post("/ui/api/design/stage/modules/unlock", headers={"X-CSRF-Token": lr.cookies["siem_csrf"]})
check("CSRF: cookie request with the header accepted", r.status_code == 200)
c.cookies.clear()
api("POST", "/ui/api/design/stage/modules/lock")
api("POST", "/ui/api/design/apply")
# remote install guards
check("remote: unconfirmed job refused", api("POST", "/ui/api/remote/jobs", {"targets": []}, expect=428).status_code == 428)
r = api("POST", "/ui/api/remote/jobs", {"confirm": True, "targets": [{"host": "10.0.0.21", "user": "ubuntu", "roles": ["wazuh-server"],
                                                                      "password": "x"}]}, expect=409)
check("remote: unknown host key refused", r.status_code == 409 and "host key" in r.text)
check("remote: signed-out caller cannot start installs", c.post("/ui/api/remote/jobs", json={}).status_code == 401)
# topology and decommission
t = api("GET", "/ui/api/topology").json()
check("topology has the log path", {"log-pipeline", "kafka", "wazuh-server", "wazuh-indexer"} <= {b["id"] for b in t["boxes"]})
check("topology edges include the queue", any(e["from"] == "log-pipeline" and e["to"] == "kafka" for e in t["edges"]))
svg = api("GET", "/ui/api/topology.svg").text
check("topology SVG is self-contained", svg.startswith("<svg") and "<script" not in svg and "http" not in svg.replace("http://www.w3.org/2000/svg", ""))
dc = api("GET", "/ui/api/decommission").json()
check("decommission not ready on an unfinished cluster", dc["ready"] is False)
check("wipe refused without the cluster name", api("POST", "/ui/api/decommission/wipe", {"confirm": True}, expect=428).status_code == 428)
check("wipe refused while checks fail", api("POST", "/ui/api/decommission/wipe",
                                            {"confirm": True, "cluster_name": "siem"}, expect=409).status_code == 409)
pkg = api("POST", "/ui/api/decommission/package", {"passphrase": "package-passphrase-1234"})
check("handover package downloads encrypted", pkg.status_code == 200 and pkg.content[:8] == b"Salted__")
dec = subprocess.run(["openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", "600000", "-pass", "pass:package-passphrase-1234"],
                     input=pkg.content, capture_output=True)
names = subprocess.run(["tar", "tzf", "-"], input=dec.stdout, capture_output=True).stdout.decode()
check("package holds CA key, map and report", all(x in names for x in ("pki/ca.key.pem", "topology.svg", "deployment-report.html")),
      names[:200])
html_report = (tmp / "data").glob("reports/*.html")
log_and_db = (tmp / "data/state.db").read_bytes()
check("admin and install passwords not in the DB", admin_pw.encode() not in log_and_db and install_pw.encode() not in log_and_db)
ok = sum(1 for r in results if r[0])
print(f"\n{ok}/{len(results)} passed")
sys.exit(0 if ok == len(results) else 1)
