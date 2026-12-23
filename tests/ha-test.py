#!/usr/bin/env python3
"""High availability of the core: one machine per component, the checks on cluster sizes, the floating addresses
(intake_vip, dashboard_vip) and the local S3 balancer.

In process (no network, no real host):
  1. the design accepts one machine per core component (with the single points of failure listed) and refuses
     sizes that cannot survive the loss of one machine (2 indexers, 2 brokers, 2 SeaweedFS, 2 OpenBao),
  2. the HA stage warns about roles that have several machines but one outside address, and about roles that the
     installer runs as independent copies,
  3. the options API takes the floating addresses; the certificate of a forwarder names the floating address
     (decided by the server from the plan, not by the request),
  4. the keepalived, UFW, nftables and HAProxy configurations rendered by the role scripts.
With Docker (optional, skipped otherwise): keepalived and HAProxy check the rendered files themselves.
Usage: python3 tests/ha-test.py"""
import base64
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "server"))
from cryptography import x509  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from siem_bootstrap import design as wizard  # noqa: E402
from siem_bootstrap.app import create_app  # noqa: E402
from siem_bootstrap.config import PRESETS  # noqa: E402

results = []


def check(name, cond, detail=""):
    results.append((bool(cond), name, detail))
    print(("PASS " if cond else "FAIL ") + name + (f"  ({detail})" if detail and not cond else ""))


# ---- 1. sizes
def design(counts, vips=None):
    d = wizard.from_plan({"roles": counts, "options": {}}, "small")
    d["roles"] = dict(counts)
    d["locked"] = {"core": True, "queue": True}
    d["vips"] = vips or {}
    d["accepted_spof"] = []   # from_plan accepts the plan's own; the wizard starts from none
    return d


one_each = {"wazuh-indexer": 1, "wazuh-server": 1, "wazuh-dashboard": 1, "kafka": 1, "log-pipeline": 1,
            "object-store": 1}
d = design(one_each)
e_core, _ = wizard.validate(dict(d, locked={}), "core")
e_queue, w_queue = wizard.validate(dict(d, locked={"core": True}), "queue")
check("one machine per core component: the core stage accepts it", e_core == [], str(e_core))
check("one machine per core component: the queue stage accepts it (1 broker, 1 forwarder, 1 SeaweedFS)",
      e_queue == [], str(e_queue))
check("one SeaweedFS machine is a warning (one copy), not an error", any("1 SeaweedFS" in w for w in w_queue), str(w_queue))
ids = {s["id"] for s in wizard.spofs(d)}
check("the HA stage lists every single point of failure of a one-each design",
      ids == {"wazuh-indexer", "wazuh-server", "wazuh-dashboard", "kafka", "log-pipeline", "object-store"}, str(ids))
e_ha, _ = wizard.validate(d, "ha")
check("the HA stage does not lock until the single points of failure are accepted", len(e_ha) == 6, str(e_ha))
d["accepted_spof"] = sorted(ids)
e_ha, _ = wizard.validate(d, "ha")
check("after 'accept-spof all' the one-each design locks", e_ha == [], str(e_ha))
for role, n, word in (("wazuh-indexer", 2, "quorum"), ("kafka", 2, "min.insync"), ("object-store", 2, "quorum")):
    dd = design(dict(one_each, **{role: n}))
    errs, _ = wizard.validate(dict(dd, locked={} if role.startswith("wazuh") else {"core": True}),
                              "core" if role.startswith("wazuh") else "queue")
    check(f"{n} x {role} refused: losing one machine would stop it", any(word in e for e in errs), str(errs))
errs, _ = wizard.validate(design(dict(one_each, openbao=2)), "ha")
check("2 OpenBao nodes refused (no Raft quorum after one failure)", any("OpenBao" in e for e in errs), str(errs))

# ---- 2. HA stage warnings
big = {"wazuh-indexer": 3, "wazuh-server": 3, "wazuh-dashboard": 2, "kafka": 3, "log-pipeline": 2, "object-store": 3,
       "openbao": 3, "keycloak": 2}
_, w = wizard.validate(design(big), "ha")
check("2 forwarders without intake_vip: the HA stage says devices would use one address", any("intake_vip" in x for x in w), str(w))
check("2 dashboards without dashboard_vip: warned", any("dashboard_vip" in x for x in w), str(w))
check("2 Keycloak machines: warned they are independent copies", any("Keycloak" in x and "independent" in x for x in w), str(w))
e, w = wizard.validate(design(big, {"intake_vip": "10.20.0.50", "dashboard_vip": "10.20.0.51"}), "ha")
check("with both floating addresses set the warnings go away",
      not any("intake_vip" in x or "dashboard_vip" in x for x in w) and e == [], str(e + w))
check("a fully redundant core has no single point of failure", wizard.spofs(design(big)) == [])
check("large preset: one Keycloak (the installer does not cluster it)", PRESETS["large"]["keycloak"] == 1)

# ---- 3. options API and certificates
tmp = Path(tempfile.mkdtemp())
(tmp / "p").write_text("ha-test-vault-passphrase-1")
plan = {"roles": {"wazuh-indexer": 1, "wazuh-server": 1, "wazuh-dashboard": 1, "kafka": 1, "log-pipeline": 2},
        "options": {"trusted_cidr": "10.0.0.0/8", "agent_on_all_nodes": False, "bootstrap_port_checks": False}}
(tmp / "plan.json").write_text(json.dumps(plan))
out = subprocess.run([sys.executable, str(ROOT / "server/siemctl"), "--data", str(tmp / "d"), "init", "--yes", "--url",
                      "https://10.20.0.5:8443", "--name", "ha", "--plan", str(tmp / "plan.json"), "--passphrase-file",
                      str(tmp / "p")], capture_output=True, text=True)
check("init", out.returncode == 0, out.stderr[-300:])
user = [ln.split("user")[1].split()[0] for ln in out.stdout.splitlines() if "Admin (full access)" in ln][0]
pw = [ln.split("password")[1].strip() for ln in out.stdout.splitlines() if "Admin (full access)" in ln][0]
inst = out.stdout.split("INSTALL PASSWORD")[1].splitlines()[1].strip()
c = TestClient(create_app(tmp / "d", background=False, passphrase="ha-test-vault-passphrase-1"), base_url="https://testserver")
admin = {"Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()}
r = c.post("/api/v1/register", json={"hostname": "fwd1", "ip": "10.20.0.31", "roles": ["log-pipeline"],
                                     "log_shipping": {"enabled": False}}, headers={"X-Install-Token": inst})
check("register a forwarder", r.status_code == 200, r.text[:200])
fwd = r.json()
check("bad intake_vip refused", c.post("/ui/api/design/options", json={"intake_vip": "10.20.0.0/24"}, headers=admin).status_code == 400)
check("intake_vip equal to a machine's address refused",
      c.post("/ui/api/design/options", json={"intake_vip": "10.20.0.31"}, headers=admin).status_code == 400)
r = c.post("/ui/api/design/options", json={"intake_vip": "10.20.0.50"}, headers=admin)
check("intake_vip set", r.status_code == 200 and r.json().get("intake_vip") == "10.20.0.50", r.text[:200])
check("dashboard_vip cannot reuse the intake address",
      c.post("/ui/api/design/options", json={"dashboard_vip": "10.20.0.50"}, headers=admin).status_code == 400)
check("intake_vip saved in plan.json", json.loads((tmp / "d/plan.json").read_text())["options"]["intake_vip"] == "10.20.0.50")
h = {"Authorization": f"Bearer {fwd['node_token']}", "X-Node-Id": fwd["node_id"]}
cert = c.post(f"/api/v1/nodes/{fwd['node_id']}/cert", json={}, headers=h).json()["cert"]
sans = [str(x) for x in x509.load_pem_x509_certificate(cert.encode()).extensions.get_extension_for_class(
    x509.SubjectAlternativeName).value.get_values_for_type(x509.IPAddress)]
check("forwarder certificate names its address, 127.0.0.1 and the floating address",
      set(sans) == {"10.20.0.31", "127.0.0.1", "10.20.0.50"}, str(sans))
r = c.post("/api/v1/register", json={"hostname": "kfk", "ip": "10.20.0.41", "roles": ["kafka"],
                                     "log_shipping": {"enabled": False}}, headers={"X-Install-Token": inst}).json()
cert = c.post(f"/api/v1/nodes/{r['node_id']}/cert", json={"extra_ips": ["10.20.0.50"]},
              headers={"Authorization": f"Bearer {r['node_token']}", "X-Node-Id": r["node_id"]}).json()["cert"]
sans = [str(x) for x in x509.load_pem_x509_certificate(cert.encode()).extensions.get_extension_for_class(
    x509.SubjectAlternativeName).value.get_values_for_type(x509.IPAddress)]
check("a machine without the role never gets the floating address, whatever it asks", "10.20.0.50" not in sans, str(sans))


# ---- 4. rendered configurations
def bash(script):
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True)


HA = ROOT / "node/lib/ha.sh"
ka = bash(f"source {HA}; vip_render intake 51 10.20.0.50/24 eth0 10.20.0.31 199 /usr/local/sbin/siem-vip-check-intake 10.20.0.32 10.20.0.33").stdout
check("keepalived: unicast to the other forwarders, the address on eth0, the health check tracked",
      "unicast_src_ip 10.20.0.31" in ka and re.search(r"unicast_peer \{\s+10\.20\.0\.32\s+10\.20\.0\.33\s+\}", ka)
      and "10.20.0.50/24 dev eth0" in ka and "chk_intake" in ka.split("track_script")[1], ka)
check("keepalived: every machine starts as backup, lowest ordinal preferred, 30 s before taking the address back",
      "state BACKUP" in ka and "priority 199" in ka and "preempt_delay 30" in ka)
ok_net = bash(f"source {HA}; vip_in_subnet 10.20.0.31/24 10.20.0.50 && echo in; vip_in_subnet 10.20.0.31/24 10.21.0.50 || echo out; "
              f"vip_in_subnet 10.20.0.31/24 10.20.0.31 || echo own; vip_in_subnet 10.20.0.31/24 10.20.0.255 || echo bcast").stdout.split()
check("the floating address must be a free address in the machine's own network", ok_net == ["in", "out", "own", "bcast"], str(ok_net))
lb = bash(f"source {HA}; printf '1 s3-1 10.20.0.21 healthy\\n2 s3-2 10.20.0.22 healthy\\n3 s3-3 10.20.0.23 healthy\\n' | s3_lb_render").stdout
check("S3 balancer: listens on 127.0.0.1 only, every SeaweedFS machine health-checked",
      "bind 127.0.0.1:18333" in lb and all(f"10.20.0.2{i}:8333 check inter 2s" in lb for i in (1, 2, 3)) and "mode tcp" in lb, lb)
rules = tmp / "before.rules"
rules.write_text("*filter\n:ufw-before-input - [0:0]\n# allow all on loopback\n-A ufw-before-input -i lo -j ACCEPT\n"
                 "-A ufw-before-output -o lo -j ACCEPT\nCOMMIT\n")
(tmp / "ha2.sh").write_text(HA.read_text().replace("/etc/ufw/before.rules", str(rules)))
bash(f"source {tmp}/ha2.sh; vrrp_ufw_apply 10.20.0.0/24; vrrp_ufw_apply 10.20.0.0/24")
txt = rules.read_text()
check("UFW: VRRP allowed from the cluster network right after the loopback rule, once on a re-run",
      txt.count("-A ufw-before-input -p 112 -s 10.20.0.0/24 -j ACCEPT") == 1
      and txt.index("-i lo -j ACCEPT") < txt.index("-p 112") < txt.index("COMMIT"), txt)
bash(f"source {tmp}/ha2.sh; vrrp_ufw_apply ''")
check("UFW: the VRRP rule is removed when no floating address is left",
      "-p 112" not in rules.read_text() and "siem-installer" not in rules.read_text())


def heredoc(script, func):
    body = Path(ROOT / "node/roles" / script).read_text()
    start = body.index(func)
    return re.search(r"<<'PY'\n(.*?)\nPY\n", body[start:], re.S).group(1)


node = {"my_ip": "10.20.0.31", "roles": {"common": {}, "log-pipeline": {"ordinal": 1}},
        "options": {"trusted_cidr": "10.0.0.0/8", "cluster_cidr": "10.20.0.0/24", "intake_vip": "10.20.0.50"},
        "port_classes": {"cluster": [9100, 9598], "intake": [6514, 5514], "admin": []}}
(tmp / "node.json").write_text(json.dumps(node))
ufw = subprocess.run([sys.executable, "-c", heredoc("hardening.sh", "ufw_plan()"), str(tmp / "node.json"),
                      "https://10.20.0.5:8443", "22", ""], capture_output=True, text=True).stdout.splitlines()
check("UFW plan: VRRP from the cluster network on a forwarder with intake_vip", "vrrp 10.20.0.0/24" in ufw, "\n".join(ufw))
nft = subprocess.run([sys.executable, "-c", heredoc("firewall.sh", "fw_render()"), str(tmp / "node.json"),
                      "https://10.20.0.5:8443", json.dumps({"nodes": [{"ip": "10.20.0.31"}, {"ip": "10.20.0.32"}]}), "22", ""],
                     capture_output=True, text=True).stdout
check("nftables: VRRP accepted from the cluster machines only", "ip protocol 112 ip saddr @cluster4 accept" in nft, nft[:400])
node["options"]["intake_vip"] = ""
(tmp / "node.json").write_text(json.dumps(node))
ufw = subprocess.run([sys.executable, "-c", heredoc("hardening.sh", "ufw_plan()"), str(tmp / "node.json"),
                      "https://10.20.0.5:8443", "22", ""], capture_output=True, text=True).stdout
nft = subprocess.run([sys.executable, "-c", heredoc("firewall.sh", "fw_render()"), str(tmp / "node.json"),
                      "https://10.20.0.5:8443", json.dumps({"nodes": []}), "22", ""], capture_output=True, text=True).stdout
check("without a floating address no VRRP rule is opened", "vrrp" not in ufw and "protocol 112" not in nft)

# ---- with Docker: the programs accept the rendered files
if shutil.which("docker") and subprocess.run(["docker", "info"], capture_output=True).returncode == 0:
    (tmp / "s3.cfg").write_text(lb)
    r = subprocess.run(["docker", "run", "--rm", "-v", f"{tmp}/s3.cfg:/c.cfg:ro", "haproxy:3.0", "haproxy", "-c", "-f", "/c.cfg"],
                       capture_output=True, text=True)
    check("HAProxy accepts the S3 balancer configuration", r.returncode == 0, (r.stdout + r.stderr)[-300:])
    main = bash(f"source {HA}; vip_main_conf").stdout
    (tmp / "ka/siem.d").mkdir(parents=True)
    (tmp / "ka/keepalived.conf").write_text(main.replace("/etc/keepalived/siem.d", "/k/siem.d"))
    (tmp / "ka/siem.d/intake.conf").write_text(ka)
    img = subprocess.run(["docker", "images", "-q", "siem-keepalived-test"], capture_output=True, text=True).stdout.strip()
    if img:
        r = subprocess.run(["docker", "run", "--rm", "-v", f"{tmp}/ka:/k:ro", "siem-keepalived-test", "bash", "-c",
                            "printf '#!/bin/sh\\nexit 0\\n' >/usr/local/sbin/siem-vip-check-intake; "
                            "chmod 755 /usr/local/sbin/siem-vip-check-intake; keepalived -t -f /k/keepalived.conf"], capture_output=True, text=True)
        check("keepalived accepts the generated configuration", r.returncode == 0, (r.stdout + r.stderr)[-400:])
    else:
        print("SKIP keepalived config test (image siem-keepalived-test not built: tests/vip-failover-test.sh builds it)")
else:
    print("SKIP Docker checks (no Docker)")

ok = sum(1 for r in results if r[0])
print(f"\n{ok}/{len(results)} checks passed")
sys.exit(0 if ok == len(results) else 1)
