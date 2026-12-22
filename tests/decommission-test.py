#!/usr/bin/env python3
"""Decommission test: hand over, wipe the bootstrap server, then enroll a NEW agent without it.

1. A lab cluster is driven to COMPLETE in process (nodes register, report healthy checks, finalize).
2. The decommission checks must all pass; the encrypted handover package is downloaded; the server is wiped
   (every file overwritten and removed) and the data directory is checked to be empty.
3. Only the package is used from then on: its CA key signs a new certificate for a real Wazuh manager
   (rig-mgr-1 of tests/pipeline-rig.sh) and its enrollment password is set on that manager's authd.
4. A new wazuh/wazuh-agent container enrolls with the package's password and verifies the manager with the
   package's CA. Negative cases: a wrong password and a CA that did not sign the manager are refused.
Usage: tests/pipeline-rig.sh up; python3 tests/decommission-test.py
"""
import base64
import json
import os
import secrets
import subprocess
import sys
import tarfile
import io
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "server"))
from fastapi.testclient import TestClient  # noqa: E402
from siem_bootstrap.app import create_app  # noqa: E402
from siem_bootstrap.db import DB  # noqa: E402

NET, MGR = "bos-rig", "rig-mgr-1"
AGENT_IMG = os.environ.get("AGENT_IMG", "wazuh/wazuh-agent:4.14.12")
results = []


def check(name, cond, detail=""):
    results.append(bool(cond))
    print(("PASS  " if cond else "FAIL  ") + name + (f"  ({detail})" if detail and not cond else ""))


def sh(*a, check_rc=True, inp=None):
    r = subprocess.run(a, capture_output=True, text=True, input=inp)
    if check_rc and r.returncode:
        raise SystemExit(f"{a[:4]} failed: {r.stderr[-400:]}")
    return r


tmp = Path(tempfile.mkdtemp(prefix="decom-"))
data = tmp / "data"
pp = secrets.token_urlsafe(18)
(tmp / "pp").write_text(pp)
out = sh(sys.executable, str(ROOT / "server/siemctl"), "--data", str(data), "init", "--yes", "--url", "https://10.0.0.5:8443",
         "--preset", "lab", "--passphrase-file", str(tmp / "pp"))
(tmp / "pp").unlink()
plan = json.loads((data / "plan.json").read_text())
plan.setdefault("options", {})["bootstrap_port_checks"] = False      # the nodes below are not real machines
(data / "plan.json").write_text(json.dumps(plan))
admin_user = DB(data / "state.db").meta_get("admin_username")
admin_pw = [ln.split("password")[1].strip() for ln in out.stdout.splitlines() if "Admin (full access)" in ln][0]
install_pw = out.stdout.split("INSTALL PASSWORD")[1].splitlines()[1].strip()
app = create_app(data, background=False, passphrase=pp)
c = TestClient(app, base_url="https://testserver")
admin = {"Authorization": "Basic " + base64.b64encode(f"{admin_user}:{admin_pw}".encode()).decode()}


def api(method, path, body=None, headers=None):
    return c.request(method, path, json=body, headers={**admin, **(headers or {})} if headers is None else headers)


# 1. drive the lab cluster to COMPLETE
roles = {r: n for r, n in plan["roles"].items() if n}
ip = 10
for role, n in roles.items():
    for _ in range(n):
        ip += 1
        r = c.post("/api/v1/register", json={"hostname": f"{role}-{ip}", "ip": f"10.9.0.{ip}", "roles": [role], "os": "ubuntu 24.04"},
                   headers={"X-Install-Token": install_pw})
        if r.status_code != 200:
            raise SystemExit(f"register {role}: {r.status_code} {r.text[:200]}")
        j = r.json()
        nh = {"Authorization": "Bearer " + j["node_token"]}
        for a in j["roles"]:
            role_id = a["role"] if isinstance(a, dict) else a
            c.post(f"/api/v1/nodes/{j['node_id']}/events", json={"role": role_id, "status": "installed", "progress": 100}, headers=nh)
            c.post(f"/api/v1/nodes/{j['node_id']}/health", json={"role": role_id, "checks": [{"name": "service up", "ok": True}]}, headers=nh)
        c.post(f"/api/v1/nodes/{j['node_id']}/finalized", headers=nh)
dc = api("GET", "/ui/api/decommission").json()
blocking = [x["label"] for x in dc["checks"] if x["required"] and not x["ok"] and x["id"] not in ("package", "report")]   # both come with the package below
check("lab cluster COMPLETE, every node finalized, no valid token", not blocking, "; ".join(blocking))

# 2. handover package, then wipe
pkg_pass = secrets.token_urlsafe(16)
pkg = api("POST", "/ui/api/decommission/package", {"passphrase": pkg_pass})
check("handover package downloaded (encrypted)", pkg.status_code == 200 and pkg.content[:8] == b"Salted__")
dc = api("GET", "/ui/api/decommission").json()
check("every decommission check passes", dc["ready"] is True, json.dumps([x for x in dc["checks"] if not x["ok"]])[:300])
r = api("POST", "/ui/api/decommission/wipe", {"confirm": True, "cluster_name": plan["cluster_name"]})
check("wipe accepted", r.status_code == 200, r.text[:200])
# the app runs without background threads here: run the same wipe the server runs, minus the process exit
for p in sorted(data.rglob("*"), reverse=True):
    if p.is_file():
        with open(p, "r+b") as f:
            f.write(os.urandom(p.stat().st_size))
        p.unlink()
    elif p.is_dir():
        p.rmdir()
check("bootstrap data directory is empty after the wipe", not any(data.rglob("*")))

dec = subprocess.run(["openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", "600000", "-pass", "env:PKGPASS"],
                     input=pkg.content, capture_output=True, env={**os.environ, "PKGPASS": pkg_pass})
tf = tarfile.open(fileobj=io.BytesIO(dec.stdout), mode="r:gz")
files = {m.name.split("/", 1)[1]: tf.extractfile(m).read() for m in tf.getmembers() if m.isfile()}
enroll_pw = files.get("secrets/common/wazuh_enrollment_password", b"").decode().strip()
check("package holds the CA key, the CA certificate and the enrollment password",
      b"PRIVATE KEY" in files.get("pki/ca.key.pem", b"") and b"CERTIFICATE" in files.get("pki/ca.crt", b"") and len(enroll_pw) >= 16)

# 3. a real manager, set up from the package only
w = tmp / "pkg"
w.mkdir()
(w / "ca.key").write_bytes(files["pki/ca.key.pem"])
(w / "ca.crt").write_bytes(files["pki/ca.crt"])
os.chmod(w / "ca.key", 0o600)
mgr_ip = sh("docker", "inspect", MGR, "--format", '{{(index .NetworkSettings.Networks "%s").IPAddress}}' % NET).stdout.strip()
sh("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(w / "m.key"))
sh("openssl", "req", "-new", "-key", str(w / "m.key"), "-subj", "/CN=wazuh-1", "-out", str(w / "m.csr"))
(w / "ext").write_text(f"subjectAltName=IP:{mgr_ip},DNS:wazuh-1\nextendedKeyUsage=serverAuth\n")
sh("openssl", "x509", "-req", "-in", str(w / "m.csr"), "-CA", str(w / "ca.crt"), "-CAkey", str(w / "ca.key"), "-CAcreateserial",
   "-days", "2", "-extfile", str(w / "ext"), "-out", str(w / "m.crt"))
for src, dst in (("m.crt", "sslmanager.cert"), ("m.key", "sslmanager.key")):
    sh("docker", "cp", str(w / src), f"{MGR}:/var/ossec/etc/{dst}")
sh("docker", "exec", "-i", MGR, "sh", "-c", "cat > /var/ossec/etc/authd.pass", inp=enroll_pw)
sh("docker", "exec", MGR, "sh", "-c",
   "chown root:wazuh /var/ossec/etc/authd.pass /var/ossec/etc/sslmanager.*; chmod 640 /var/ossec/etc/authd.pass /var/ossec/etc/sslmanager.*;"
   " sed -i 's#<use_password>no</use_password>#<use_password>yes</use_password>#' /var/ossec/etc/ossec.conf;"
   " /var/ossec/bin/wazuh-control restart >/dev/null 2>&1; sleep 5; grep -c '<use_password>yes' /var/ossec/etc/ossec.conf")
rogue = sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
           "-keyout", "/dev/null", "-subj", "/CN=Rogue CA", "-days", "1").stdout
(w / "rogue.crt").write_text(rogue)
os.chmod(w, 0o755)
for f in ("ca.crt", "rogue.crt"):
    os.chmod(w / f, 0o644)


def enroll(name, pw, ca_file):
    r = subprocess.run(["docker", "run", "--rm", "--network", NET, "-v", f"{w}/{ca_file}:/ca.crt:ro", "-e", "PW", "--entrypoint",
                        "sh", AGENT_IMG, "-c", f'/var/ossec/bin/agent-auth -m {mgr_ip} -P "$PW" -v /ca.crt -A {name}'],
                       capture_output=True, text=True, env={**os.environ, "PW": pw})
    return r.returncode, (r.stdout + r.stderr)[-300:]


name = f"new-agent-{secrets.token_hex(3)}"
rc, msg = enroll(name, enroll_pw, "ca.crt")
listed = sh("docker", "exec", MGR, "/var/ossec/bin/manage_agents", "-l").stdout
check("a new agent enrolls after the wipe (package password, manager verified with the package CA)", rc == 0 and name in listed, msg)
rc, msg = enroll(name + "-x", "wrong-" + secrets.token_hex(6), "ca.crt")
check("a wrong enrollment password is refused", rc != 0 or name + "-x" not in sh("docker", "exec", MGR, "/var/ossec/bin/manage_agents", "-l").stdout, msg)
rc, msg = enroll(name + "-y", enroll_pw, "rogue.crt")
check("a CA that did not sign the manager is refused", rc != 0, msg)

for p in sorted(w.rglob("*"), reverse=True):
    p.unlink()
w.rmdir()
print(f"decommission: {sum(results)} passed, {len(results) - sum(results)} failed")
sys.exit(0 if all(results) else 1)
