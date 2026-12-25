"""Start a new bootstrap server for a cluster that was installed earlier, from its handover package.

The bootstrap server is deleted after the install. Months later, to add modules (MISP, DFIR-IRIS, Velociraptor,
more agents...), 'siemctl restore' rebuilds one from the encrypted handover package:
  * the same cluster CA (new machines get certificates the running ones already trust),
  * every secret, the plan, the wizard state and the discovery facts (Kafka, forwarders, managers...),
  * the installed machines, marked as finished: they are not touched unless you run 'install.sh --refresh' on them,
  * a new install password, new web console accounts and a new server certificate, all printed once.
The versions running on the cluster are read from the Wazuh manager API (or given with --wazuh-version), so the
new machines match them: a Wazuh agent is never newer than the managers it reports to.
Roles that join a running cluster with their own certificates or quorum (Wazuh indexer/manager/dashboard, Kafka,
SeaweedFS, OpenBao) stay closed: each project documents how to add such a node.
"""
from __future__ import annotations

import io
import json
import re
import ssl
import tarfile
import time
import uuid
from typing import Callable, Optional

from .config import ROLE_BY_ID


def read_package(blob: bytes, passphrase: str) -> dict[str, bytes]:
    """Decrypt and unpack a handover package. Returns {relative path: content}."""
    from .handover import openssl_dec
    raw = openssl_dec(blob, passphrase)
    files: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
        for m in tar.getmembers():
            if not m.isfile():
                continue
            parts = m.name.split("/", 1)
            if len(parts) != 2 or not parts[0].startswith("siem-handover-") or ".." in parts[1].split("/"):
                continue   # only regular files under the package's own top folder
            f = tar.extractfile(m)
            if f:
                files[parts[1]] = f.read()
    for need in ("plan.json", "state.json", "pki/ca.crt"):
        if need not in files:
            raise ValueError(f"the handover package has no {need}")
    if "pki/ca.key.pem" not in files:
        raise ValueError("the handover package has no CA key (pki/ca.key.pem): new machines could not get certificates")
    return files


def synth_kv(state: dict, inventory: dict) -> dict[str, str]:
    """Discovery facts for packages made before kv.json existed (0.2.x): rebuilt from the machines and roles."""
    kv: dict[str, str] = {}
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    kafka = []
    for n in state.get("nodes", []):
        ip = n["ip"]
        for r in n.get("roles", []):
            role, name = r["role"], r["name"]
            if role == "wazuh-server":
                kv[f"wazuh/server/{name}/installed"] = now
                kv[f"wazuh/server/{name}/ready"] = ip
            elif role == "wazuh-indexer":
                kv[f"wazuh/indexer/{name}/installed"] = now
                kv["wazuh/cluster_started"] = now
            elif role == "kafka":
                kafka.append((r["ordinal"], ip))
                kv[f"kafka/{name}/started"] = now
            elif role == "log-pipeline":
                kv[f"forwarder/{name}/ready"] = f"{ip}:6514"
            elif role == "object-store":
                kv[f"object-store/{name}/ready"] = f"https://{ip}:8333"
                kv.setdefault("object-store/endpoint", f"https://{ip}:8333")
            elif role == "misp":
                kv["integration/misp_url"] = f"https://{ip}"
            elif role == "dfir-iris":
                kv["integration/iris_url"] = f"https://{ip}"
            elif role == "glpi":
                kv["glpi/url"] = f"http://{ip}:8090"
            elif role == "keycloak" and r["ordinal"] == 1:
                kv["keycloak/realm_ready"] = f"https://{ip}:8443/realms/siem"
            elif role == "openbao" and r["ordinal"] == 1:
                kv["openbao/leader_ready"] = f"https://{ip}:8200"
    if kafka:
        kv["kafka/bootstrap"] = ",".join(f"{ip}:9092" for _, ip in sorted(kafka))
    for k, v in (inventory.get("facts") or {}).items():
        kv.setdefault(k, str(v))
    return kv


def wazuh_api_creds(install_tar: Optional[bytes]) -> tuple[str, str, str]:
    """(user, password, root CA PEM) of the Wazuh API, from wazuh-install-files.tar."""
    if not install_tar:
        return "", "", ""
    with tarfile.open(fileobj=io.BytesIO(install_tar)) as tar:
        def read(name: str) -> str:
            try:
                f = tar.extractfile(f"wazuh-install-files/{name}")
                return f.read().decode() if f else ""
            except KeyError:
                return ""
        pw, ca, env = read("wazuh-passwords.txt"), read("root-ca.pem"), read("credentials.env")
    # Wazuh 5's installation assistant keeps the passwords in credentials.env (user wazuh = WAZUH_MANAGER_API_PASSWORD)
    m = re.search(r"^WAZUH_MANAGER_API_PASSWORD=(.+)$", env, re.M)
    if m:
        return "wazuh", m.group(1).strip().strip("'\""), ca
    pairs = re.findall(r"api_username:\s*'?([^'\s]+)'?\s*\n\s*api_password:\s*'?([^'\s]+)'?", pw)
    for u, p in pairs:
        if u == "wazuh":
            return u, p, ca
    return (pairs[0][0], pairs[0][1], ca) if pairs else ("", "", ca)


def probe_wazuh_version(manager_ips: list[str], user: str, password: str, ca: str,
                        http: Optional[Callable] = None) -> tuple[str, str]:
    """Ask the managers' API which Wazuh version runs. Returns (version or '', what happened)."""
    from .checks import _basic, _http
    http = http or _http
    if not user:
        return "", "no Wazuh API credentials in the package"
    last = ""
    for ip in manager_ips:
        base = f"https://{ip}:55000"
        try:
            st, body = http("POST", base + "/security/user/authenticate", {"Authorization": _basic(user, password)},
                            ca_pem=ca)
            tok = json.loads(body or b"{}").get("data", {}).get("token") if st == 200 else None
            if not tok:
                last = f"{ip}: API login refused (HTTP {st})"
                continue
            st, body = http("GET", base + "/", {"Authorization": f"Bearer {tok}"}, ca_pem=ca)
            ver = json.loads(body or b"{}").get("data", {}).get("api_version", "") if st == 200 else ""
            ver = ver.lstrip("v")
            if re.fullmatch(r"\d+\.\d+\.\d+", ver):
                return ver, f"read from the manager API on {ip}"
            last = f"{ip}: no version in the API answer (HTTP {st})"
        except (OSError, ValueError, ssl.SSLError) as e:
            last = f"{ip}: {e}"
    return "", last or "no Wazuh manager in the package"


def import_into(db, files: dict[str, bytes], plan: dict) -> dict:
    """Write the machines, roles, health, discovery facts and secrets of the package into a fresh database."""
    state = json.loads(files["state.json"])
    inventory = json.loads(files.get("inventory.json", b"{}"))
    now = time.time()
    n_nodes = n_roles = 0
    for n in state.get("nodes", []):
        nid = n.get("id") or str(uuid.uuid4())
        db.x("INSERT INTO nodes(id,hostname,ip,fqdn,os,token_hash,registered_at,last_seen,finalized_at) "
             "VALUES(?,?,?,?,?,?,?,?,?)",
             (nid, n["hostname"], n["ip"], n.get("fqdn"), n.get("os"), "", n.get("registered_at") or now,
              n.get("last_seen") or now, n.get("finalized_at") or now))
        n_nodes += 1
        for r in n.get("roles", []):
            if r["role"] not in ROLE_BY_ID:
                continue
            db.x("INSERT INTO node_roles(node_id,role,ordinal,name,requested,status,step,progress,updated_at) "
                 "VALUES(?,?,?,?,?,?,?,?,?)",
                 (nid, r["role"], r["ordinal"], r["name"], int(r.get("requested", 1)), r.get("status", "healthy"),
                  r.get("step"), int(r.get("progress", 100)), r.get("updated_at") or now))
            n_roles += 1
            checks = r.get("checks") or [{"name": "state at handover", "ok": r.get("status") == "healthy", "detail": ""}]
            for c in checks:
                db.x("INSERT OR REPLACE INTO health(node_id,role,name,ok,detail,ts) VALUES(?,?,?,?,?,?)",
                     (nid, r["role"], c["name"], int(bool(c.get("ok"))),
                      f"at handover: {c.get('detail') or ''}".strip(), c.get("ts") or now))
        for p in n.get("ports", []):
            db.x("INSERT OR REPLACE INTO port_checks(node_id,port,ok,detail,ts) VALUES(?,?,?,?,?)",
                 (nid, p["port"], int(bool(p.get("ok"))), f"at handover: {p.get('detail') or ''}".strip(),
                  p.get("ts") or now))
        if n.get("opts"):
            db.meta_set(f"node_opts/{nid}", n["opts"])
    for i in state.get("integrations", []):
        db.x("INSERT OR REPLACE INTO integrations(name,source,target,status,detail,node_id,ts) VALUES(?,?,?,?,?,?,?)",
             (i["name"], i.get("source"), i.get("target"), i["status"], i.get("detail"), i.get("node_id"),
              i.get("ts") or now))
    if "kv.json" in files:
        kv = {r["key"]: r["value"] for r in json.loads(files["kv.json"])}
        kv_source = "kv.json"
    else:
        kv = synth_kv(state, inventory)
        kv_source = "rebuilt from the machines (package made before 0.3.0)"
    for k, v in kv.items():
        db.x("INSERT OR REPLACE INTO kv(key,value,node_id,updated_at) VALUES(?,?,?,?)", (k, v, "restore", now))
    n_secrets = 0
    for name, value in files.items():
        if name.startswith("secrets/") and not name.endswith("/"):
            db.secret_put(name[len("secrets/"):], value, "restore")
            n_secrets += 1
    pems = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\n?",
                      files.get("pki/issued-certs.pem", b"").decode(errors="replace"), re.S)
    for c in pems:
        db.x("INSERT INTO certs(node_id,common_name,cert_pem,issued_at) VALUES(?,?,?,?)", (None, "", c, now))
    db.meta_set("completed_at", state.get("completed_at") or now)
    if any(r["role"] in ("wazuh-indexer", "wazuh-server", "wazuh-dashboard")
           for n in state.get("nodes", []) for r in n.get("roles", [])):
        db.meta_set("wazuh_config_locked", True)
    return {"nodes": n_nodes, "roles": n_roles, "secrets": n_secrets, "facts": len(kv), "facts_source": kv_source,
            "cluster": state.get("cluster_name") or plan.get("cluster_name")}
