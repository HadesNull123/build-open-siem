#!/usr/bin/env python3
"""Remote install over SSH, against two Docker containers running sshd (image built from ubuntu:24.04 with
openssh-server and sudo: see tests/README or the test log). Covers: host key scan and trust, password login with a
sudo password, private key with a passphrase, live log, no credential in the DB, the event log, the server log
or left on the targets, host key change refused, wrong password reported, re-run with new credentials.
Usage: python3 tests/remote-install-test.py IMAGE  (default siem-ssh-target:test)"""
import base64
import json
import os
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMAGE = sys.argv[1] if len(sys.argv) > 1 else "siem-ssh-target:test"
BR = os.environ.get("BRIDGE_IP", "172.17.0.1")
PORT = 18444
SECRETS = {"deploy_pw": "Ssh-Pass-Remote-123", "key_pp": "key-pass-phrase-77", "sudo_key": "Sudo-Key-User-456"}
KEY = Path(os.environ.get("TEST_KEY", "/tmp/rk")).read_text()
results = []


def check(name, cond, detail=""):
    results.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + name + (f"  ({detail})" if detail and not cond else ""), flush=True)


def sh(*a, **k):
    return subprocess.run(a, capture_output=True, text=True, **k)


work = Path(tempfile.mkdtemp())
(work / "pp").write_text("remote-test-vault-passphrase")
(work / "plan.json").write_text(json.dumps({"roles": {"selftest": 2}, "options": {"test_mode": True,
                                            "agent_on_all_nodes": False, "bootstrap_port_checks": False}}))
init = sh(sys.executable, str(ROOT / "server/siemctl"), "--data", str(work / "d"), "init", "--yes", "--url",
          f"https://{BR}:{PORT}", "--name", "remote", "--plan", str(work / "plan.json"), "--test-mode",
          "--passphrase-file", str(work / "pp")).stdout
admin_user = [ln.split()[4] for ln in init.splitlines() if "Admin (full" in ln][0]
admin_pw = [ln.split()[6] for ln in init.splitlines() if "Admin (full" in ln][0]
log = open(work / "server.log", "w")
srv = subprocess.Popen([sys.executable, str(ROOT / "server/siemctl"), "--data", str(work / "d"), "serve", "--port", str(PORT),
                        "--passphrase-file", str(work / "pp")], stdout=log, stderr=log,
                       env={**os.environ, "SIEM_UI_DIR": "/nonexistent", "HTTPS_PROXY": "", "https_proxy": ""})
ctx = ssl.create_default_context(cafile=str(work / "d/pki/ca.crt"))
ctx.check_hostname = False
auth = "Basic " + base64.b64encode(f"{admin_user}:{admin_pw}".encode()).decode()
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))


def api(method, path, body=None):
    req = urllib.request.Request(f"https://127.0.0.1:{PORT}{path}", method=method, headers={
        "Authorization": auth, "Content-Type": "application/json"}, data=json.dumps(body).encode() if body is not None else None)
    try:
        with opener.open(req, timeout=60) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


for _ in range(30):
    try:
        if api("GET", "/ui/api/me")[0] == 200:
            break
    except OSError:
        time.sleep(1)
targets = []
for name in ("rt-1", "rt-2"):
    sh("docker", "rm", "-f", name)
    sh("docker", "run", "-d", "--name", name, "--hostname", name, IMAGE, "bash", "-c",
       "chown root:root /run/sshd; chmod 755 /run/sshd; ssh-keygen -A >/dev/null; /usr/sbin/sshd; sleep infinity")
    ip = sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name).stdout.strip()
    targets.append((name, ip))
time.sleep(3)
fps = {}
for name, ip in targets:
    st, k = api("POST", "/ui/api/remote/scan", {"host": ip, "port": 22})
    real = sh("docker", "exec", name, "ssh-keygen", "-lf", "/etc/ssh/ssh_host_ed25519_key.pub").stdout.split()[1]
    check(f"host key of {name} read and matches the machine", st == 200 and k["fingerprint"] == real and not k["trusted"],
          f"{st} {k}")
    fps[name] = k
st, _ = api("POST", "/ui/api/remote/jobs", {"confirm": True, "targets": [
    {"host": targets[0][1], "user": "deploy", "roles": ["selftest"], "password": SECRETS["deploy_pw"]}]})
check("install refused before the host key is trusted", st == 409)
for name, ip in targets:
    api("POST", "/ui/api/remote/trust", {"host": ip, "port": 22, "fingerprint": fps[name]["fingerprint"], "type": fps[name]["type"]})
st, j = api("POST", "/ui/api/remote/jobs", {"confirm": True, "concurrency": 2, "options": {"harden": "no"}, "targets": [
    {"host": targets[0][1], "user": "deploy", "roles": ["selftest"], "password": SECRETS["deploy_pw"],
     "sudo_password": SECRETS["deploy_pw"]},
    {"host": targets[1][1], "user": "keyuser", "roles": ["selftest"], "private_key": KEY, "passphrase": SECRETS["key_pp"],
     "sudo_password": SECRETS["sudo_key"]}]})
check("batch of 2 machines started", st == 200, str(j))
job = j.get("id")
seen_args = set()
for _ in range(120):
    for name, _ip in targets:
        ps = sh("docker", "exec", name, "ps", "-eo", "args").stdout
        seen_args.update(ps.splitlines())
    st, v = api("GET", f"/ui/api/remote/jobs/{job}")
    if v.get("state") != "running":
        break
    time.sleep(2)
for t in v["targets"]:
    check(f"{t['user']}@{t['host']} installed over SSH", t["state"] == "done", f"{t['state']} {t['error']} {t['log'][-5:]}")
check("live log streamed", all(len(t["log"]) > 5 for t in v["targets"]))
check("no credential in the target's process list during the install",
      not any(s in a for a in seen_args for s in SECRETS.values()))
for name, _ip in targets:
    left = sh("docker", "exec", name, "bash", "-c", "ls -d /tmp/siem-remote.* 2>/dev/null; grep -rs siem /etc/sudoers.d; "
              "cat /root/.ssh/authorized_keys 2>/dev/null").stdout.strip()
    check(f"nothing left on {name} (no temp dir, sudoers entry or authorized key)", left == "", left)
    reg = sh("docker", "exec", name, "test", "-s", "/etc/siem-installer/node.json").returncode == 0
    check(f"{name} registered with the bootstrap server", reg)
time.sleep(2)
raw = (work / "d/state.db").read_bytes()
logtxt = (work / "server.log").read_text()
st, ev = api("GET", "/ui/api/events?limit=2000")
evtxt = json.dumps(ev)
for label, s in list(SECRETS.items()) + [("private key", KEY.splitlines()[1])]:
    check(f"{label} not in the DB, the event log or the server log", s.encode() not in raw and s not in logtxt and s not in evtxt)
check("audit trail of the job in the event log", f"Remote install job {job} started" in evtxt and "finished" in evtxt)
# host key change
sh("docker", "exec", targets[1][0], "bash", "-c", "rm -f /etc/ssh/ssh_host_*; ssh-keygen -A >/dev/null; pkill -HUP sshd || true")
time.sleep(2)
st, k = api("POST", "/ui/api/remote/scan", {"host": targets[1][1], "port": 22})
check("changed host key detected", st == 200 and k["changed"] is True)
st, j = api("POST", "/ui/api/remote/jobs", {"confirm": True, "options": {"harden": "no"}, "targets": [
    {"host": targets[1][1], "user": "keyuser", "roles": ["selftest"], "private_key": KEY, "passphrase": SECRETS["key_pp"],
     "sudo_password": SECRETS["sudo_key"]}]})
for _ in range(30):
    st, v = api("GET", f"/ui/api/remote/jobs/{j['id']}")
    if v["state"] != "running":
        break
    time.sleep(1)
check("install refused on a changed host key", v["targets"][0]["state"] == "failed" and "mismatch" in (v["targets"][0]["error"] or ""),
      v["targets"][0]["error"])
# wrong password, then re-run with the right one
st, j = api("POST", "/ui/api/remote/jobs", {"confirm": True, "options": {"harden": "no"}, "targets": [
    {"host": targets[0][1], "user": "deploy", "roles": ["selftest"], "password": "wrong-password-xyz", "sudo_password": "x"}]})
for _ in range(60):
    st, v = api("GET", f"/ui/api/remote/jobs/{j['id']}")
    if v["state"] != "running":
        break
    time.sleep(1)
check("wrong password reported as failed", v["targets"][0]["state"] == "failed", str(v["targets"][0]["error"]))
st, r = api("POST", f"/ui/api/remote/jobs/{j['id']}/resume", {"confirm": True, "options": {"harden": "no"}, "targets": [
    {"key": f"{targets[0][1]}:22", "password": SECRETS["deploy_pw"], "sudo_password": SECRETS["deploy_pw"]}]})
for _ in range(90):
    st, v = api("GET", f"/ui/api/remote/jobs/{r['id']}")
    if v["state"] != "running":
        break
    time.sleep(2)
check("re-run with the right credentials succeeds (installer resumes)", v["targets"][0]["state"] == "done", str(v["targets"][0]["error"]))
srv.terminate()
for name, _ in targets:
    sh("docker", "rm", "-f", name)
print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
