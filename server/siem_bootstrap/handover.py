"""Handover and decommission of the bootstrap server.

The bootstrap server is temporary. Before it is deleted:
  * every node must be finalized (its token is revoked and dropped, it never calls the server again),
  * the CA key and every secret must be handed over: to OpenBao (the cluster's own or an existing one) and/or to
    an encrypted package that the operator downloads,
  * the deployment report and the topology map go into that package,
then the data directory is overwritten and deleted.
"""
from __future__ import annotations

import base64
import io
import json
import os
import ssl
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Optional

README = """SIEM CLUSTER HANDOVER PACKAGE
=============================
inventory.json      Machines, roles, node names, ports (no secrets).
state.json          State and health check results at export time.
kv.json, design.json  Discovery facts (addresses, no secrets) and the wizard state: 'siemctl restore' reads them
                    to start a new bootstrap server for this cluster when you add modules later.
events.log          The full install event log (secrets redacted).
topology.svg/.json  Map of the installed cluster and its data flows.
deployment-report.* Report of the installation (no secrets).
secrets/            Every password and key generated or entered during the install:
  common/wazuh_enrollment_password   Wazuh agent enrollment password (new agents enroll with it)
  wazuh/wazuh-install-files.tar      Wazuh certificates and wazuh-passwords.txt (dashboard admin password)
  openbao/init.json                  OpenBao UNSEAL KEYS + ROOT TOKEN: split among 3 people, then delete this copy
  external/<component>/...           credentials you entered for existing components
  <role>/...                         admin passwords of each component
pki/ca.crt          Cluster CA certificate (public).
pki/ca.key.pem      Cluster CA private key: issues more node certificates. Keep offline.
pki/issued-certs.pem Every certificate the bootstrap server issued.

Decrypt:  openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -in FILE -out handover.tar.gz && tar xzf handover.tar.gz

Do this now:
 1. Change the admin password of every web UI after the first login.
 2. Split the OpenBao unseal keys among several people, revoke the root token after creating admin accounts.
 3. Keep this package in encrypted offline storage, never on a machine of the cluster.
"""


def openssl_enc(data: bytes, passphrase: str, iterations: int = 600000) -> bytes:
    """Encrypts exactly like 'openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt' (openssl can decrypt it)."""
    from cryptography.hazmat.primitives import hashes, padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    salt = os.urandom(8)
    km = PBKDF2HMAC(hashes.SHA256(), 48, salt, iterations).derive(passphrase.encode())
    padder = padding.PKCS7(128).padder()
    enc = Cipher(algorithms.AES(km[:32]), modes.CBC(km[32:])).encryptor()
    return b"Salted__" + salt + enc.update(padder.update(data) + padder.finalize()) + enc.finalize()


def openssl_dec(blob: bytes, passphrase: str, iterations: int = 600000) -> bytes:
    """Decrypts what openssl_enc (or 'openssl enc -aes-256-cbc -pbkdf2 -iter 600000') produced."""
    from cryptography.hazmat.primitives import hashes, padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    if blob[:8] != b"Salted__" or len(blob) < 32:
        raise ValueError("not an encrypted handover package")
    salt = blob[8:16]
    km = PBKDF2HMAC(hashes.SHA256(), 48, salt, iterations).derive(passphrase.encode())
    dec = Cipher(algorithms.AES(km[:32]), modes.CBC(km[32:])).decryptor()
    padded = dec.update(blob[16:]) + dec.finalize()
    unpad = padding.PKCS7(128).unpadder()
    try:
        return unpad.update(padded) + unpad.finalize()
    except ValueError:
        raise ValueError("wrong passphrase for this handover package") from None


def build_package(app, data_dir: Path, ca_key_pem: Optional[bytes], passphrase: str) -> bytes:
    """Encrypted tar.gz with everything needed to run the cluster without the bootstrap server."""
    from . import report, topology
    db = app.state.db
    st = app.state.compute_state()
    buf = io.BytesIO()

    def add(tar: tarfile.TarFile, name: str, content: bytes) -> None:
        ti = tarfile.TarInfo(name)
        ti.size, ti.mtime, ti.mode = len(content), int(time.time()), 0o600
        tar.addfile(ti, io.BytesIO(content))

    inv = app.state.build_inventory()
    root = f"siem-handover-{st['cluster_name']}"
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        add(tar, f"{root}/inventory.json", json.dumps(inv, indent=2).encode())
        add(tar, f"{root}/state.json", json.dumps(st, indent=2, default=str).encode())
        add(tar, f"{root}/plan.json", (data_dir / "plan.json").read_bytes())
        kv = [dict(r) for r in db.q("SELECT key, value, node_id, updated_at FROM kv ORDER BY key")]
        add(tar, f"{root}/kv.json", json.dumps(kv, indent=2).encode())
        add(tar, f"{root}/design.json", json.dumps(db.meta_get("design") or {}, indent=2).encode())
        lines = []
        for e in db.q("SELECT e.*, n.hostname FROM events e LEFT JOIN nodes n ON n.id=e.node_id ORDER BY e.id"):
            ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(e["ts"]))
            lines.append(f"{ts} [{e['level']}] {e['hostname'] or '-'} {e['role'] or '-'} {e['step'] or '-'}: {e['message']}")
        add(tar, f"{root}/events.log", ("\n".join(lines) + "\n").encode())
        for s in db.q("SELECT name FROM secrets ORDER BY name"):
            add(tar, f"{root}/secrets/{s['name']}", db.secret_get(s["name"]) or b"")
        add(tar, f"{root}/pki/ca.crt", (data_dir / "pki" / "ca.crt").read_bytes())
        if ca_key_pem:
            add(tar, f"{root}/pki/ca.key.pem", ca_key_pem)
        certs = "".join(f"# node {c['node_id']} {c['common_name']}\n{c['cert_pem']}"
                        for c in db.q("SELECT * FROM certs ORDER BY id"))
        add(tar, f"{root}/pki/issued-certs.pem", certs.encode())
        add(tar, f"{root}/README-HANDOVER.txt", README.encode())
        md, page = report.generate(app)
        add(tar, f"{root}/deployment-report.md", md.encode())
        add(tar, f"{root}/deployment-report.html", page.encode())
        topo = topology.build(app)
        add(tar, f"{root}/topology.json", json.dumps(topo, indent=2).encode())
        add(tar, f"{root}/topology.svg", topology.svg(topo).encode())
    return openssl_enc(buf.getvalue(), passphrase)


def bao_target(app) -> Optional[dict]:
    """Where to hand the secrets over: an existing OpenBao/Vault, or the cluster's own OpenBao."""
    db, plan = app.state.db, app.state.plan
    ext = plan.get("external", {}).get("openbao")
    if ext:
        tok = db.secret_get("external/openbao/token")
        return {"addr": ext["addr"].rstrip("/"), "token": tok.decode() if tok else "", "mount": ext.get("mount") or "secret",
                "ca": ext.get("ca_pem") or "", "own": False}
    if plan["roles"].get("openbao"):
        row = db.one("SELECT value FROM kv WHERE key='openbao/leader_ready'")
        init = db.secret_get("openbao/init.json")
        if not row or not init:
            return None
        tok = json.loads(init).get("root_token", "")
        return {"addr": row["value"].rstrip("/"), "token": tok, "mount": "siem", "ca": app.state.ca_cert.decode(), "own": True}
    return None


def _bao(t: dict, method: str, path: str, body: Optional[dict] = None) -> tuple[int, dict]:
    ctx = ssl.create_default_context()
    if t["ca"]:
        ctx.load_verify_locations(cadata=t["ca"])
        ctx.check_hostname = False
    req = urllib.request.Request(t["addr"] + path, method=method, data=json.dumps(body).encode() if body else None,
                                 headers={"X-Vault-Token": t["token"], "Content-Type": "application/json"})
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))
        with opener.open(req, timeout=15) as r:   # direct, never through a proxy
            raw = r.read()
            return r.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except ValueError:
            return e.code, {}


def to_openbao(app, ca_key_pem: Optional[bytes]) -> dict:
    """Write the CA key and every secret to KV v2 under <mount>/siem/... Returns a summary (no values)."""
    t = bao_target(app)
    if not t:
        raise RuntimeError("No OpenBao to hand over to: add the openbao role or describe an existing OpenBao/Vault")
    if t["own"]:
        st, mounts = _bao(t, "GET", "/v1/sys/mounts")
        if st != 200:
            raise RuntimeError(f"OpenBao refused the mount list (HTTP {st})")
        if f"{t['mount']}/" not in mounts.get("data", mounts):
            st, _ = _bao(t, "POST", f"/v1/sys/mounts/{t['mount']}", {"type": "kv", "options": {"version": "2"}})
            if st not in (200, 204):
                raise RuntimeError(f"Could not enable the KV engine '{t['mount']}' (HTTP {st})")
    db = app.state.db
    n = 0
    items = [(s["name"], db.secret_get(s["name"]) or b"") for s in db.q("SELECT name FROM secrets ORDER BY name")]
    items.append(("pki/ca.crt", app.state.ca_cert))
    if ca_key_pem:
        items.append(("pki/ca.key", ca_key_pem))
    for name, value in items:
        try:
            payload = {"value": value.decode()} if value.isascii() else {"value_b64": base64.b64encode(value).decode()}
        except UnicodeDecodeError:
            payload = {"value_b64": base64.b64encode(value).decode()}
        st, _ = _bao(t, "POST", f"/v1/{t['mount']}/data/siem/{name}", {"data": payload})
        if st not in (200, 204):
            raise RuntimeError(f"OpenBao refused {name} (HTTP {st})")
        n += 1
    # read one back to prove it landed
    st, back = _bao(t, "GET", f"/v1/{t['mount']}/data/siem/pki/ca.crt")
    if st != 200:
        raise RuntimeError(f"Could not read back from OpenBao (HTTP {st})")
    return {"addr": t["addr"], "mount": t["mount"], "path": f"{t['mount']}/siem/", "items": n, "own": t["own"]}


def checks(app) -> list[dict]:
    """Everything that must be true before the bootstrap server can be deleted."""
    db = app.state.db
    st = app.state.compute_state()
    out = []

    def add(cid: str, ok: bool, label: str, detail: str = "", required: bool = True) -> None:
        out.append({"id": cid, "ok": bool(ok), "label": label, "detail": detail, "required": required})

    add("complete", st["state"] == "COMPLETE", "The whole cluster passes its checks", f"state {st['state']}")
    pending = [n["hostname"] for n in st["nodes"] if not n.get("finalized_at")]
    add("finalized", not pending, "Every node is finalized: token revoked, no runtime call to this server",
        ("waiting: " + ", ".join(pending[:10])) if pending else f"{len(st['nodes'])} nodes")
    running = [j["id"] for j in app.state.remote_jobs.list() if j["state"] == "running"]
    add("remote", not running, "No remote install is running", ", ".join(running))
    tok = db.one("SELECT COUNT(*) AS c FROM nodes WHERE token_hash != ''")["c"]
    add("tokens", tok == 0, "No node token is still valid", f"{tok} still valid" if tok else "")
    exp = db.meta_get("handover_exported_at")
    add("package", bool(exp), "Encrypted handover package downloaded (secrets, CA key, report, map)",
        time.strftime("%F %T", time.localtime(exp)) if exp else "not yet")
    bao = db.meta_get("handover_openbao")
    t = bao_target(app)
    add("openbao", bool(bao) or t is None,
        "Secrets and CA key copied to OpenBao" if t else "No OpenBao in the plan: the package is the only copy",
        (f"{bao['items']} items in {bao['path']} at {bao['addr']}" if bao else
         ("not yet" if t else "add OpenBao later and import the package")), required=t is not None)
    add("report", (Path(app.state.data_dir) / "reports" / "deployment-report.html").exists() or bool(exp),
        "Deployment report generated", "")
    return out
