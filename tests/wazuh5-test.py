#!/usr/bin/env python3
"""Wazuh 5 support, in process (FastAPI TestClient and the role scripts' own helpers, no real host):
  1. the plan option wazuh_major (siemctl init --wazuh-major, options API) and its lock once a Wazuh machine exists,
  2. the wizard: Wazuh 5 notes on the core stage, refusals for what Wazuh 5 cannot do (existing Wazuh 5 managers,
     log_path direct, cloud-logs), warnings for the integrations that become manual,
  3. config.yml with the "manager" section of the Wazuh 5 installation assistant; with Docker and the assistant
     source (WAZUH5_ASSISTANT=path to a wazuh-install.sh built from wazuh-installation-assistant v5.0.0), the real
     assistant generates the certificates and passwords from it,
  4. ports and firewall: a Wazuh 5 manager opens 1517 to the log-source network and never 514, 1514 or 1515; the
     UFW plan of the hardening role follows; the bootstrap server's port check expects 1517 and 55000,
  5. the vault: only a manager may write an enrollment token, every machine may read it,
  6. install.sh picks the Wazuh 5 versions, the end-to-end test line becomes a decodable SSH event,
  7. lib/wazuh5-setup.py and lib/wazuh5-conf.py on real Wazuh 5 files (from the official images when Docker is
     there, else on samples), the restore path reads credentials.env.
Usage: python3 tests/wazuh5-test.py"""
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "server"))
from fastapi.testclient import TestClient  # noqa: E402
from siem_bootstrap import design as wizard  # noqa: E402
from siem_bootstrap import restore  # noqa: E402
from siem_bootstrap.app import create_app  # noqa: E402
from siem_bootstrap.config import port_classes, wazuh_check_ports  # noqa: E402

results = []


def check(name, cond, detail=""):
    results.append((bool(cond), name, detail))
    print(("PASS " if cond else "FAIL ") + name + (f"  ({detail})" if detail and not cond else ""))


def bash(script, env=None):
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, cwd=str(ROOT))


HAVE_DOCKER = shutil.which("docker") and subprocess.run(["docker", "info"], capture_output=True).returncode == 0
tmp = Path(tempfile.mkdtemp())

# ---- 1. option wazuh_major
(tmp / "p").write_text("wazuh5-test-passphrase-1")
plan = {"roles": {"wazuh-indexer": 1, "wazuh-server": 2, "wazuh-dashboard": 1, "kafka": 1, "log-pipeline": 1},
        "options": {"trusted_cidr": "10.0.0.0/8", "cluster_cidr": "10.20.0.0/24", "admin_cidr": "10.30.0.0/24",
                    "agent_on_all_nodes": False, "bootstrap_port_checks": False}}
(tmp / "plan.json").write_text(json.dumps(plan))


def init(data, extra=()):
    return subprocess.run([sys.executable, str(ROOT / "server/siemctl"), "--data", str(data), "init", "--yes", "--url",
                           "https://10.20.0.5:8443", "--name", "w5", "--plan", str(tmp / "plan.json"),
                           "--passphrase-file", str(tmp / "p"), *extra], capture_output=True, text=True)


out = init(tmp / "d", ["--wazuh-major", "5.0"])
check("siemctl init --wazuh-major 5.0", out.returncode == 0, out.stderr[-300:])
check("plan.json records wazuh_major 5.0", json.loads((tmp / "d/plan.json").read_text())["options"]["wazuh_major"] == "5.0")
user = [ln.split("user")[1].split()[0] for ln in out.stdout.splitlines() if "Admin (full access)" in ln][0]
pw = [ln.split("password")[1].strip() for ln in out.stdout.splitlines() if "Admin (full access)" in ln][0]
inst = out.stdout.split("INSTALL PASSWORD")[1].splitlines()[1].strip()
admin = {"Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()}
c = TestClient(create_app(tmp / "d", background=False, passphrase="wazuh5-test-passphrase-1"), base_url="https://testserver")
o = c.get("/ui/api/design/options", headers=admin).json()
check("options API shows wazuh_major 5.0, not locked yet", o.get("wazuh_major") == "5.0" and not o.get("wazuh_major_locked"), str(o))
check("wazuh_major other than 4.14 / 5.0 refused",
      c.post("/ui/api/design/options", json={"wazuh_major": "4.13"}, headers=admin).status_code == 400)
check("wazuh_version must match the branch (4.14.12 refused on a Wazuh 5 cluster)",
      c.post("/ui/api/design/options", json={"wazuh_version": "4.14.12"}, headers=admin).status_code == 400)
check("wazuh_version 5.0.0 accepted", c.post("/ui/api/design/options", json={"wazuh_version": "5.0.0"}, headers=admin).status_code == 200)
c.post("/ui/api/design/options", json={"wazuh_version": ""}, headers=admin)
out4 = init(tmp / "d4")
check("default init stays on Wazuh 4.14", json.loads((tmp / "d4/plan.json").read_text())["options"].get("wazuh_major") == "4.14")
check("siemctl init refuses a wrong --wazuh-major", init(tmp / "dx", ["--wazuh-major", "6"]).returncode != 0)


# ---- 2. wizard
def dz(counts, **kw):
    d = wizard.from_plan({"roles": counts, "options": {}}, "small")
    d["locked"] = {"core": True, "queue": True, "ha": True}
    d.update(kw)
    return d


core = {"wazuh-indexer": 1, "wazuh-server": 1, "wazuh-dashboard": 1, "kafka": 1, "log-pipeline": 1}
e, w = wizard.validate(dz(core, wazuh_major="5.0", locked={}), "core")
check("core stage on Wazuh 5: no error, notes on Ubuntu 24.04/26.04, one manager per agent, rules",
      e == [] and any("24.04" in x for x in w) and any("one manager" in x for x in w) and any("Sigma" in x for x in w), str(e + w))
e, w = wizard.validate(dz(core, locked={}), "core")
check("core stage on Wazuh 4.14: no Wazuh 5 note", not any("Wazuh 5.0" in x for x in w), str(w))
d5 = dz(core, wazuh_major="5.0", locked={})
d5["existing"] = {"wazuh": {"manager_hosts": "10.1.1.1"}}
e, _ = wizard.validate(d5, "core")
check("existing Wazuh 5 managers refused", any("Existing Wazuh 5" in x for x in e), str(e))
e, _ = wizard.validate(dz(core, wazuh_major="5.0", log_path="direct", locked={"core": True}), "queue")
check("log_path direct refused on Wazuh 5 (no syslog listener)", any("log_path" in x for x in e), str(e))
e, w = wizard.validate(dz(dict(core, **{"dfir-iris": 1, "misp": 1}), wazuh_major="5.0", host_roles=["cloud-logs"]), "modules")
check("cloud-logs refused on Wazuh 5", any("cloud-logs" in x for x in e), str(e))
check("IRIS and MISP listed as manual integrations on Wazuh 5", any("does not wire" in x and "MISP" in x for x in w), str(w))
e, _ = wizard.validate(dz(core, wazuh_major="4.14", host_roles=["cloud-logs"]), "modules")
check("cloud-logs still accepted on Wazuh 4.14", not any("cloud-logs" in x for x in e), str(e))


def reg(host, ip, roles):
    r = c.post("/api/v1/register", json={"hostname": host, "ip": ip, "roles": roles, "hardening": {"enabled": True, "level": 1},
                                         "log_shipping": {"enabled": False}}, headers={"X-Install-Token": inst})
    return r


nodes = {}
for host, ip, roles in (("idx1", "10.20.0.11", ["wazuh-indexer"]), ("mgr1", "10.20.0.21", ["wazuh-server"]),
                        ("mgr2", "10.20.0.22", ["wazuh-server"]), ("dash1", "10.20.0.31", ["wazuh-dashboard"]),
                        ("fwd1", "10.20.0.41", ["log-pipeline", "kafka"])):
    r = reg(host, ip, roles)
    check(f"register {host} ({', '.join(roles)})", r.status_code == 200, r.text[:200])
    nodes[host] = r.json()
o = c.get("/ui/api/design/options", headers=admin).json()
check("once Wazuh machines are registered the Wazuh version is locked", o.get("wazuh_major_locked") is True, str(o))
r = c.post("/ui/api/design/options", json={"wazuh_major": "4.14"}, headers=admin)
check("switching an installed cluster to 4.14 refused (no in-place change between 4 and 5)",
      r.status_code == 409 and "in-place" in r.text, r.text[:200])
check("registration tells the node the cluster runs Wazuh 5", nodes["mgr1"]["options"].get("wazuh_major") == "5.0")


def hdr(n):
    return {"Authorization": f"Bearer {n['node_token']}", "X-Node-Id": n["node_id"]}


# ---- 3. config.yml
r = c.get("/api/v1/wazuh/config.yml", headers=hdr(nodes["idx1"]))
cfg = r.text
check("config.yml served to a Wazuh node", r.status_code == 200, r.text[:200])
check("config.yml has the Wazuh 5 'manager' section (not 'server')", "\n  manager:\n" in cfg and "\n  server:" not in cfg, cfg)
check("two managers: wazuh-1 master, wazuh-2 worker",
      re.search(r"name: wazuh-1\n\s+ip: \"10.20.0.21\"\n\s+node_type: master", cfg)
      and re.search(r"name: wazuh-2\n\s+ip: \"10.20.0.22\"\n\s+node_type: worker", cfg), cfg)
check("a non-Wazuh machine cannot read config.yml", c.get("/api/v1/wazuh/config.yml", headers=hdr(nodes["fwd1"])).status_code == 403)
assistant = os.environ.get("WAZUH5_ASSISTANT", "")
if HAVE_DOCKER and assistant and Path(assistant).is_file():
    g = tmp / "g"
    g.mkdir()
    shutil.copy(assistant, g / "wazuh-install.sh")
    (g / "config.yml").write_text(cfg)
    res = subprocess.run(["docker", "run", "--rm", "-v", f"{g}:/w", "-w", "/w", "ubuntu:24.04", "bash", "-c",
                          "apt-get -qq update >/dev/null 2>&1; apt-get -qq install -y openssl curl gawk systemd >/dev/null 2>&1;"
                          "bash wazuh-install.sh --generate-config-files >/dev/null 2>&1; tar tf wazuh-install-files.tar;"
                          "chmod -R a+rwX /w"], capture_output=True, text=True)
    members = res.stdout
    check("real Wazuh 5 assistant accepts the config.yml and makes certificates for every node",
          all(f"wazuh-install-files/{n}" in members for n in ("indexer-1.pem", "wazuh-1-remoted.pem", "wazuh-2-remoted.pem",
                                                               "dashboard-1.pem", "credentials.env", "clusterkey")), members[-400:])
    tarf = g / "wazuh-install-files.tar"
    if tarf.exists():
        sh = (f"WAZUH_MAJOR=5.0; source {ROOT}/node/lib/wazuh.sh; W_TAR={tarf}; "
              "for u in admin kibanaserver wazuh wazuh-wui; do p=$(wazuh_pw $u); [ ${#p} -ge 12 ] && echo ok-$u; done")
        got = bash("SIEM_HOME=/nonexistent; " + sh).stdout.split()
        check("wazuh_pw reads every password from the Wazuh 5 credentials.env", len(got) == 4, str(got))
        user_, pw_, ca_ = restore.wazuh_api_creds(tarf.read_bytes())
        check("siemctl restore reads the Wazuh 5 API user and password from credentials.env",
              user_ == "wazuh" and len(pw_) >= 12 and "BEGIN CERTIFICATE" in ca_)
else:
    print("SKIP real Wazuh 5 assistant (set WAZUH5_ASSISTANT to a built wazuh-install.sh and have Docker)")

# ---- 4. ports and firewall
opts5 = dict(nodes["mgr1"]["options"])
pc = nodes["mgr1"]["port_classes"]
check("Wazuh 5 manager: 1517 open to the log-source network", 1517 in pc["intake"], str(pc))
check("Wazuh 5 manager: 514, 1514 and 1515 never opened", not ({514, 1514, 1515} & set(sum(pc.values(), []))), str(pc))
check("Wazuh 5 manager: 1516 and 55000 only for the cluster network", {1516, 55000} <= set(pc["cluster"]), str(pc))
pc4 = port_classes(["wazuh-server"], {"_plan_roles": {"kafka": 1, "log-pipeline": 1}})
check("Wazuh 4 manager unchanged: 1514/1515 open, no 1517", {1514, 1515} <= set(pc4["intake"]) and 1517 not in sum(pc4.values(), []), str(pc4))
check("bootstrap port check expects 1517 and 55000 on a Wazuh 5 manager",
      wazuh_check_ports(opts5) == [1517, 55000] and wazuh_check_ports({}) == [1514, 1515, 55000])
UFW = re.search(r"<<'PY'\n(.*?)\nPY\n", (ROOT / "node/roles/hardening.sh").read_text().split("ufw_plan()")[1], re.S).group(1)
n = nodes["mgr1"]
nj = tmp / "node-mgr1.json"
nj.write_text(json.dumps({"my_ip": "10.20.0.21", "roles": {k: {} for k in n["roles"]}, "options": n["options"],
                          "port_classes": n["port_classes"], "open_ports": n["open_ports"], "deploy_mode": n["deploy_mode"],
                          "uses_docker": n.get("uses_docker", False)}))
lines = subprocess.run([sys.executable, "-c", UFW, str(nj), "https://10.20.0.5:8443", "22", ""], capture_output=True,
                       text=True).stdout.splitlines()
allows = {(int(ln.split()[1].split("/")[0]), ln.split()[2]) for ln in lines if ln.startswith("allow ")}
check("UFW on a Wazuh 5 manager: 1517 from 10.0.0.0/8, 1516/55000 from 10.20.0.0/24, nothing on 1514/1515/514",
      (1517, "10.0.0.0/8") in allows and (1516, "10.20.0.0/24") in allows and (55000, "10.20.0.0/24") in allows
      and not any(p in (514, 1514, 1515) for p, _ in allows), str(sorted(allows)))

# ---- 5. vault: enrollment tokens
tok = b"eyJ2ZXIiOjEsInRlc3QiOnRydWV9"   # dummy, not a real token
r = c.put("/api/v1/secrets/wazuh/enrollment_token/wazuh-1", content=tok, headers=hdr(nodes["mgr1"]))
check("the master manager stores an enrollment token", r.status_code == 200, r.text[:200])
r = c.put("/api/v1/secrets/wazuh/enrollment_token/wazuh-1", content=b"forged", headers=hdr(nodes["fwd1"]))
check("a forwarder cannot replace an enrollment token", r.status_code == 403, r.text[:200])
r = c.put("/api/v1/secrets/wazuh/enrollment_token/wazuh-1", content=b"forged", headers=hdr(nodes["dash1"]))
check("a dashboard cannot replace an enrollment token", r.status_code == 403, r.text[:200])
r = c.get("/api/v1/secrets/wazuh/enrollment_token/wazuh-1", headers=hdr(nodes["fwd1"]))
check("every machine can read the token of the manager it dials", r.status_code == 200 and r.content == tok, r.text[:100])
check("the forwarder still cannot read the Wazuh install tar",
      c.get("/api/v1/secrets/wazuh/wazuh-install-files.tar", headers=hdr(nodes["fwd1"])).status_code == 403)
db_bytes = b"".join(p.read_bytes() for p in (tmp / "d").glob("state.db*"))
check("the token is not stored in clear in the database", tok not in db_bytes)

# ---- 6. install.sh and the end-to-end line
nodej = tmp / "node.json"
nodej.write_text(json.dumps({"options": {"wazuh_major": "5.0", "live_versions": {}}}))
snip = (ROOT / "node/install.sh").read_text()
snip = snip[snip.index("# Wazuh branch of the cluster"):snip.index('mapfile -t MY_ROLES')]
stub = ('json_get() { python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))" "$1" "$2"; };'
        'die() { echo "DIE $*"; exit 1; }; note() { :; };'
        f'SIEM_ETC={tmp}; source {ROOT}/node/versions.env; ')
r = bash(stub + snip.replace("$SIEM_ETC/node.json", str(nodej)) + '\necho "$WAZUH_MAJOR|$WAZUH_INSTALL_URL|$WAZUH_APT_REPO|$WAZUH_AGENT_VERSION"')
v = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else r.stderr
check("install.sh on a Wazuh 5 cluster uses the 5.0 assistant, 5.x repository and 5.0 agent",
      v.startswith("5.0|https://packages.wazuh.com/production/5.x/installation-assistant/wazuh-install-5.0.0.sh|"
                   "https://packages.wazuh.com/production/5.x/apt/|5.0.0"), v)
nodej.write_text(json.dumps({"options": {"wazuh_major": "5.0", "live_versions": {"wazuh": "4.14.12"}}}))
r = bash(stub + snip.replace("$SIEM_ETC/node.json", str(nodej)))
check("install.sh refuses a 4.x live version on a Wazuh 5 cluster", "DIE" in r.stdout, r.stdout + r.stderr)
nodej.write_text(json.dumps({"options": {"live_versions": {}}}))
r = bash(stub + snip.replace("$SIEM_ETC/node.json", str(nodej)) + '\necho "$WAZUH_MAJOR|$WAZUH_AGENT_VERSION"')
check("install.sh on a default cluster keeps Wazuh 4.14", r.stdout.strip().endswith("4.14|4.14.12-1"), r.stdout + r.stderr)
common = f"source {ROOT}/node/lib/common.sh 2>/dev/null; SIEM_ETC={tmp}; "
nodej.write_text(json.dumps({"options": {"wazuh_major": "5.0"}}))
r = bash(common + "e2e_msg SIEME2Eabc123 agent")
check("Wazuh 5 end-to-end line is an SSH login failure whose user is the nonce",
      r.stdout == "sshd[4242]: Invalid user siem-e2e-SIEME2Eabc123 from 192.0.2.10 port 4242", r.stdout + r.stderr)
nodej.write_text(json.dumps({"options": {}}))
r = bash(common + "e2e_msg SIEME2Eabc123 agent")
check("Wazuh 4 end-to-end line unchanged (rule 100900)", r.stdout == "siem-e2e: SIEM-E2E-TEST nonce=SIEME2Eabc123 source=agent", r.stdout)

# ---- 7. helpers on Wazuh 5 files
setup = tmp / "setup"
if HAVE_DOCKER and subprocess.run(["docker", "image", "inspect", "wazuh/wazuh-indexer:5.0.0"], capture_output=True).returncode == 0:
    cid = subprocess.run(["docker", "create", "wazuh/wazuh-indexer:5.0.0"], capture_output=True, text=True).stdout.strip()
    subprocess.run(["docker", "cp", f"{cid}:/usr/share/wazuh-indexer/config/wazuh-indexer-setup", str(setup)], capture_output=True)
    subprocess.run(["docker", "rm", cid], capture_output=True)
    src = "the official wazuh-indexer:5.0.0 image"
else:
    setup.mkdir()
    for p in ("stream-events-policy", "stream-findings-policy"):
        (setup / f"{p}.json").write_text(json.dumps({"policy": {"policy_id": p, "default_state": "hot", "states": [
            {"name": "hot", "actions": [{"rollover": {"min_primary_shard_size": "20gb"}}],
             "transitions": [{"state_name": "delete", "conditions": {"min_rollover_age": "1h"}}]},
            {"name": "delete", "actions": [{"delete": {}}], "transitions": []}],
            "ism_template": [{"index_patterns": ["x"]}], "last_updated_time": 1}}))
    (setup / "setup.yml").write_text("#templates.streams.events.settings.index.number_of_shards: 1\n")
    src = "sample files (no Docker image)"
helper = ROOT / "node/lib/wazuh5-setup.py"
r1 = subprocess.run([sys.executable, str(helper), str(setup), "90", "3"], capture_output=True, text=True)
r2 = subprocess.run([sys.executable, str(helper), str(setup), "90", "3"], capture_output=True, text=True)
pol = json.loads((setup / "stream-events-policy.json").read_text())
pol = pol.get("policy", pol)
hot = [s for s in pol["states"] if s["name"] == "hot"][0]
ymlt = (setup / "setup.yml").read_text()
check(f"wazuh5-setup.py on {src}: events deleted 90 days after a daily rollover",
      r1.returncode == 0 and hot["actions"][-1]["rollover"].get("min_index_age") == "1d"
      and hot["transitions"][0]["conditions"] == {"min_rollover_age": "90d"}, r1.stderr)
check("wazuh5-setup.py: 3 primary shards for events and findings, custom policies switched on",
      "templates.streams.events.settings.index.number_of_shards: 3" in ymlt and "policies.stream-findings-policy.custom: true" in ymlt)
check("wazuh5-setup.py runs again without adding its block twice", r2.returncode == 0 and ymlt.count("siem-installer BEGIN") == 1)
(setup / "setup.yml").write_text(ymlt + "policies.stream-events-policy.custom: false\n")
r3 = subprocess.run([sys.executable, str(helper), str(setup), "90", "3"], capture_output=True, text=True)
check("wazuh5-setup.py refuses a key the operator set already (the plugin allows a key once)", r3.returncode != 0, r3.stdout)
conf = tmp / "mgr.conf"
conf.write_text("<wazuh_config>\n  <remote>\n    <legacy>\n      <enabled>yes</enabled>\n      <port>1514</port>\n    </legacy>\n  </remote>\n</wazuh_config>\n")
h2 = ROOT / "node/lib/wazuh5-conf.py"
subprocess.run([sys.executable, str(h2), "legacy-off", str(conf)])
subprocess.run([sys.executable, str(h2), "legacy-off", str(conf)])
t = conf.read_text()
check("wazuh5-conf.py legacy-off: the 4.x channel disabled, safe to run again", "<enabled>no</enabled>" in t and "yes" not in t, t)
ag = tmp / "agent.conf"
ag.write_text("<ossec_config>\n  <agent>\n    <manager>\n      <endpoint>10.20.0.21</endpoint>\n    </manager>\n  </agent>\n</ossec_config>\n")
for _ in range(2):
    subprocess.run([sys.executable, str(h2), "agent-batch", str(ag)])
t = ag.read_text()
check("wazuh5-conf.py agent-batch: one 16M / 5s batch block inside <agent>", t.count("<batch>") == 1 and "<size>16M</size>" in t
      and t.index("<batch>") < t.index("</agent>"), t)

ok = sum(1 for r in results if r[0])
print(f"{ok}/{len(results)} checks passed")
shutil.rmtree(tmp, ignore_errors=True)
sys.exit(0 if ok == len(results) else 1)
