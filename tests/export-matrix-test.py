#!/usr/bin/env python3
"""Generated-script matrix: export every role alone, every predefined group, and the all-in-one script with
several option sets; for each script check bash -n, ShellCheck on the installer part, placeholder substitution,
the embedded bundle (tar + every library and role file passes bash -n), and that no secret is inside.
Usage: python3 tests/export-matrix-test.py   (needs ShellCheck in PATH for the ShellCheck column)"""
import base64
import io
import itertools
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "server"))
from siem_bootstrap.app import create_app  # noqa: E402
from siem_bootstrap.config import EXPORT_GROUPS, ROLES  # noqa: E402

PASS = "matrix-test-passphrase-1"
tmp = Path(tempfile.mkdtemp())
(tmp / "pp").write_text(PASS)
init = subprocess.run([sys.executable, str(ROOT / "server/siemctl"), "--data", str(tmp / "d"), "init", "--yes", "--url",
                       "https://10.0.0.5:8443", "--preset", "small", "--package", "full", "--passphrase-file", str(tmp / "pp")],
                      capture_output=True, text=True, check=True).stdout
secrets = [ln.split()[-1] for ln in init.splitlines() if "password" in ln.lower() and ln.strip().startswith(("Admin", "Viewer"))]
secrets.append(init.split("INSTALL PASSWORD")[1].splitlines()[1].strip())
app = create_app(tmp / "d", background=False, passphrase=PASS)
for s in app.state.db.q("SELECT name FROM secrets"):
    secrets.append(app.state.db.secret_get(s["name"]).decode(errors="ignore"))
ca_key = (tmp / "d/pki/ca.key.enc").read_text()
export = app.state.export_scripts
have_sc = shutil.which("shellcheck") is not None
rows = []


def check(label, mode, roles="", group="", **o):
    data, name, media = export(mode, roles, group, o.get("harden", "yes"), o.get("level", 1), o.get("deploy", "auto"),
                               o.get("ship", "yes"), o.get("fwd", "auto"), o.get("ver", "pinned"), o.get("src", ""),
                               o.get("fw", "no"), o.get("cidr", ""))
    scripts = []
    if media == "application/gzip":
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            scripts = [(m.name, t.extractfile(m).read()) for m in t.getmembers() if m.isfile()]
    else:
        scripts = [(name, data)]
    res = {"bash -n": True, "shellcheck": True, "placeholders": True, "bundle": True, "no secrets": True}
    for nm, sc in scripts:
        text = sc.decode()
        head, _, b64 = text.partition("\n__SIEM_BUNDLE_BELOW__\n")
        f = tmp / "s.sh"
        f.write_text(text)
        if subprocess.run(["bash", "-n", str(f)], capture_output=True).returncode:
            res["bash -n"] = False
        (tmp / "h.sh").write_text(head + "\n")
        if have_sc and subprocess.run(["shellcheck", "-S", "warning", "-e", "SC2034", str(tmp / "h.sh")], capture_output=True).returncode:
            res["shellcheck"] = False
        leftovers = [ln for ln in head.splitlines() if "__EXPORT_" in ln and '"__EXPORT_""' not in ln]
        if any("__BOOT_" in ln for ln in head.splitlines()) or any(not ln.strip().startswith(("[[", "EXPORT_")) for ln in leftovers):
            res["placeholders"] = False
        try:
            raw = base64.b64decode(b64)
            with tarfile.open(fileobj=io.BytesIO(raw)) as t:
                d = tmp / "b"
                shutil.rmtree(d, ignore_errors=True)
                t.extractall(d, filter="data")
            files = list(d.rglob("*.sh"))
            if not (d / "lib/common.sh").exists() or any(subprocess.run(["bash", "-n", str(x)], capture_output=True).returncode for x in files):
                res["bundle"] = False
        except Exception:
            res["bundle"] = False
        for s in secrets:
            if s and len(s) >= 8 and (s in text or s in raw.decode(errors="ignore")):
                res["no secrets"] = False
        if "ENCRYPTED PRIVATE KEY" in text or ca_key[40:80] in text:
            res["no secrets"] = False
    rows.append((label, len(scripts), res))


roles = [r["id"] for r in ROLES if not r.get("auto") and not r.get("test_only")]
for r in roles:
    check(f"single {r}", "single", r)
for g in EXPORT_GROUPS:
    check(f"group {g}", "combined", group=g)
check("all-in-one", "all")
check("one per tool (tar.gz, 5 tools)", "single", ",".join(roles[:5]))
for harden, fw, ver, fwd in itertools.product(["yes", "ask", "no"], ["no", "ask", "yes"], ["pinned", "latest"], ["auto", "direct"]):
    check(f"wazuh-agent harden={harden} firewall={fw} versions={ver} forwarder={fwd}", "single", "wazuh-agent",
          harden=harden, fw=fw, cidr="10.10.0.0/24" if fw == "yes" else "", ver=ver, fwd=fwd)
check("log-pipeline with sources", "single", "log-pipeline", src="syslog-plain,http")
check("cloud-logs on the master", "combined", "wazuh-server,cloud-logs", src="office365,github")

cols = ["bash -n", "shellcheck", "placeholders", "bundle", "no secrets"]
bad = [r for r in rows if not all(r[2].values())]
print(f"| Export | Scripts | {' | '.join(cols)} |")
print("|---|---|" + "---|" * len(cols))
for label, n, res in rows:
    if res in [b[2] for b in bad] or label.startswith(("all-in-one", "group", "one per tool")) or label.startswith("single wazuh"):
        print(f"| {label} | {n} | " + " | ".join("pass" if res[c] else "FAIL" for c in cols) + " |")
print(f"\n{len(rows)} exports, {sum(n for _, n, _ in rows)} scripts, {len(rows) - len(bad)} fully passing"
      + ("" if have_sc else " (ShellCheck not installed: column not checked)"))
for b in bad:
    print("FAIL", b[0], {k: v for k, v in b[2].items() if not v})
sys.exit(1 if bad else 0)
