#!/usr/bin/env python3
"""Every machine the installer sets up is hardened the same way, module machines included.

In process (FastAPI TestClient and the Python inside the role scripts, no real host). For one machine per role:
  1. registering as install.sh does (hardening on, the default) adds the CIS hardening and the post-install
     hardening to the machine,
  2. a machine with a role that runs containers is marked so its hardening also writes Docker's DOCKER-USER rules
     and the Docker daemon settings (ports that Docker publishes bypass UFW),
  3. the UFW and DOCKER-USER plan opens each of the role's ports to its network class only, and nothing else,
  4. every port the role's own script publishes through Docker is one of the role's planned ports.
Usage: python3 tests/module-hardening-test.py"""
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "server"))
from fastapi.testclient import TestClient  # noqa: E402
from siem_bootstrap.app import create_app  # noqa: E402
from siem_bootstrap.config import LOCAL_PORTS, ROLES, USES_DOCKER  # noqa: E402

results = []


def check(name, cond, detail=""):
    results.append((bool(cond), name, detail))
    if not cond:
        print("FAIL " + name + (f"  ({detail})" if detail else ""))


AUTO = {"common", "hardening", "hardening-post", "firewall", "log-shipper", "velociraptor-client", "wazuh-agent",
        "selftest", "wazuh-queue-consumer"}
roles = [r["id"] for r in ROLES if r["id"] not in AUTO and r["id"] != "cloud-logs"]
tmp = Path(tempfile.mkdtemp())
(tmp / "p").write_text("module-hardening-passphrase-1")
plan = {"roles": {r: 1 for r in roles} | {"cloud-logs": 1},
        "options": {"trusted_cidr": "10.0.0.0/8", "cluster_cidr": "10.20.0.0/24", "admin_cidr": "10.30.0.0/24",
                    "agent_on_all_nodes": False, "bootstrap_port_checks": False}}
(tmp / "plan.json").write_text(json.dumps(plan))
out = subprocess.run([sys.executable, str(ROOT / "server/siemctl"), "--data", str(tmp / "d"), "init", "--yes", "--url",
                      "https://10.20.0.5:8443", "--name", "mh", "--plan", str(tmp / "plan.json"), "--passphrase-file",
                      str(tmp / "p")], capture_output=True, text=True)
check("init with one machine per role", out.returncode == 0, out.stderr[-300:])
inst = out.stdout.split("INSTALL PASSWORD")[1].splitlines()[1].strip()
c = TestClient(create_app(tmp / "d", background=False, passphrase="module-hardening-passphrase-1"),
               base_url="https://testserver")


def heredoc(script, func):
    body = Path(ROOT / "node/roles" / script).read_text()
    start = body.index(func)
    return re.search(r"<<'PY'\n(.*?)\nPY\n", body[start:], re.S).group(1)


UFW = heredoc("hardening.sh", "ufw_plan()")
DOCKER_EXPR = re.search(r'json_get "\$SIEM_ETC/node.json" "([^"]+)"',
                        Path(ROOT / "node/roles/hardening.sh").read_text().split("docker_mode() {")[1]).group(1)
NETS = {"cluster": "10.20.0.0/24", "intake": "10.0.0.0/8", "admin": "10.30.0.0/24"}
tested = 0
for i, role in enumerate(roles):
    req = [role, "cloud-logs"] if role == "wazuh-server" else [role]   # cloud-logs runs on the manager master
    r = c.post("/api/v1/register", json={"hostname": f"m{i}", "ip": f"10.20.0.{100 + i}", "roles": req,
                                         "hardening": {"enabled": True, "level": 1}, "log_shipping": {"enabled": False}},
               headers={"X-Install-Token": inst})
    if r.status_code != 200:
        check(f"{role}: registers", False, r.text[:200])
        continue
    n = r.json()
    tested += 1
    have = set(n["roles"])
    check(f"{role}: CIS hardening and post-install hardening added", {"hardening", "hardening-post"} <= have, str(sorted(have)))
    want_docker = role in USES_DOCKER
    check(f"{role}: marked as running containers = {want_docker}", bool(n.get("uses_docker")) == want_docker)
    node = {"my_ip": f"10.20.0.{100 + i}", "roles": {k: {} for k in n["roles"]}, "options": n["options"],
            "port_classes": n["port_classes"], "open_ports": n["open_ports"], "deploy_mode": n["deploy_mode"],
            "uses_docker": n.get("uses_docker", False)}
    nj = tmp / f"node-{role}.json"
    nj.write_text(json.dumps(node))
    dm = eval(DOCKER_EXPR, {}, {"d": node})   # the test that docker_mode() runs on node.json
    check(f"{role}: the hardening's Docker part runs (DOCKER-USER rules, daemon settings) = {want_docker}",
          bool(dm) == (want_docker or n["deploy_mode"] == "docker"), str(dm))
    plan_lines = subprocess.run([sys.executable, "-c", UFW, str(nj), "https://10.20.0.5:8443", "22", ""],
                                capture_output=True, text=True).stdout.splitlines()
    allows = {(int(ln.split()[1].split("/")[0]), ln.split()[2]) for ln in plan_lines if ln.startswith("allow ")}
    dockers = {(int(ln.split()[1]), ln.split()[2]) for ln in plan_lines if ln.startswith("docker ")}
    expect = {(p, NETS[cls]) for cls, ps in n["port_classes"].items() for p in ps}
    check(f"{role}: UFW opens exactly the role's ports, each to its own network", {x for x in allows} == expect,
          f"ufw={sorted(allows)} expected={sorted(expect)}")
    check(f"{role}: DOCKER-USER rules follow the same classes", dockers == expect, f"{sorted(dockers)} vs {sorted(expect)}")
    check(f"{role}: no loopback-only port is opened", not any(p in LOCAL_PORTS for p, _ in allows), str(sorted(allows)))
    check(f"{role}: SSH limited to the admin network, the cluster and the bootstrap server",
          all(ln.split()[2] != "any" for ln in plan_lines if ln.startswith("ssh ")), "\n".join(plan_lines))
    text = "".join(Path(ROOT / f"node/roles/{x}.sh").read_text() for x in req)
    pub = {int(m) for m in re.findall(r'["\s-](?:\d+\.\d+\.\d+\.\d+:)?(\d{2,5}):\d{2,5}["\]]', text)}
    loc = {int(m) for m in re.findall(r"127\.0\.0\.1:(\d+):\d+", text)}
    planned = {p for ps in n["port_classes"].values() for p in ps} | set(n["open_ports"])
    check(f"{role}: every port its Docker stack publishes is planned", (pub - loc) <= planned, f"{sorted(pub - loc - planned)}")

check(f"every installable role was registered and checked ({tested} of {len(roles)})", tested == len(roles))
ok = sum(1 for r in results if r[0])
print(f"{ok}/{len(results)} checks passed ({tested} roles)")
sys.exit(0 if ok == len(results) else 1)
