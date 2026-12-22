"""Bootstrap server: API for the nodes and the progress web UI.

Three kinds of authentication:
  * Install password (header X-Install-Token): only to read the plan and register a node.
  * Per-node token (Authorization: Bearer ...): issued at registration.
  * Web accounts (admin/viewer, username and password generated at init): sign in at /login,
    sessions kept in memory (HttpOnly, Secure, SameSite=Strict cookie). HTTP Basic is still accepted for scripts.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import secrets
import socket
import tarfile
import threading
import time
import uuid
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from . import pki, vault
from .config import (ALWAYS_IN_BUNDLE, DEFAULT_OPTIONS, DOCKER_ROLES, EXPORT_GROUPS, NODE_DIR,
                     ROLE_BY_ID, ROLE_IDS, ROLES, SECRET_GROUPS, SECRET_SHARED, SOURCES, STATIC_DIR,
                     WAZUH_ROLES)
from .db import DB

STATUS_OK = {"healthy"}


def load_plan(data_dir: Path) -> dict:
    plan = json.loads((data_dir / "plan.json").read_text())
    opts = dict(DEFAULT_OPTIONS)
    opts.update(plan.get("options", {}))
    plan["options"] = opts
    plan["roles"] = {k: int(v) for k, v in plan.get("roles", {}).items() if k in ROLE_BY_ID}
    return plan


def build_bundle(node_dir: Path, roles: Optional[list[str]] = None) -> bytes:
    """Bundle of lib + roles + versions.env. roles=None: every role; a list: only those roles (+ base roles)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for sub in ("lib", "versions.env"):
            p = node_dir / sub
            if p.exists():
                tar.add(str(p), arcname=sub)
        keep = None if roles is None else set(roles) | set(ALWAYS_IN_BUNDLE) | {"selftest"}
        for f in sorted((node_dir / "roles").glob("*.sh")):
            if keep is None or f.stem in keep:
                tar.add(str(f), arcname=f"roles/{f.name}")
    return buf.getvalue()


def port_conflicts(roles: list[str]) -> Optional[str]:
    used: dict[int, str] = {}
    for r in roles:
        for p in ROLE_BY_ID[r]["ports"]:
            if p in used:
                return f"{r} and {used[p]} both use port {p}"
            used[p] = r
    return None


class FailLimiter:
    """Temporarily block an IP after repeated wrong install or admin passwords."""

    def __init__(self, max_fail: int = 10, window: int = 600):
        self.max_fail, self.window = max_fail, window
        self.fails: dict[str, list[float]] = {}
        self.lock = threading.Lock()

    def blocked(self, ip: str) -> bool:
        with self.lock:
            now = time.time()
            lst = [t for t in self.fails.get(ip, []) if now - t < self.window]
            self.fails[ip] = lst
            return len(lst) >= self.max_fail

    def fail(self, ip: str) -> None:
        with self.lock:
            self.fails.setdefault(ip, []).append(time.time())


def unlock(db: DB, passphrase: str) -> bytes:
    salt, check = db.meta_get("vault_salt"), db.meta_get("vault_check")
    if not salt or not check:
        raise ValueError("Vault not initialised")
    key = vault.derive_key(passphrase, bytes.fromhex(salt))
    if not vault.verify(key, bytes.fromhex(check)):
        raise ValueError("Wrong vault passphrase")
    return key


def create_app(data_dir: Path, node_dir: Path = NODE_DIR, background: bool = True,
               passphrase: Optional[str] = None) -> FastAPI:
    data_dir = Path(data_dir)
    db = DB(data_dir / "state.db")
    plan = load_plan(data_dir)
    opts = plan["options"]
    ca_cert = (data_dir / "pki" / "ca.crt").read_bytes()
    ca_key: Optional[bytes] = None
    if passphrase is not None:
        db.key = unlock(db, passphrase)
        db.load_redactions()
        ca_key = pki.decrypt_key_pem((data_dir / "pki" / "ca.key.enc").read_bytes(), passphrase)
    server_cert = (data_dir / "pki" / "server.crt").read_bytes()
    bundle = build_bundle(node_dir)
    bundle_sha = hashlib.sha256(bundle).hexdigest()
    limiter = FailLimiter()
    basic = HTTPBasic(auto_error=False)

    app = FastAPI(title="SIEM bootstrap", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.db = db
    app.state.plan = plan

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        return resp

    def client_ip(request: Request) -> str:
        return request.client.host if request.client else "?"

    # ------------------------------------------------------------------ auth
    def require_install_token(request: Request, x_install_token: str = Header(default="")) -> None:
        ip = client_ip(request)
        if limiter.blocked(ip):
            raise HTTPException(429, "Too many wrong passwords, try again in 10 minutes")
        stored = db.meta_get("install_token_hash")
        exp = db.meta_get("install_token_expires")
        if exp and time.time() > exp:
            raise HTTPException(401, "The install password has expired: run 'siemctl reset-password install'")
        if not x_install_token or not stored or not pki.verify_secret(x_install_token, stored):
            limiter.fail(ip)
            db.event("warn", f"Wrong install password from {ip}")
            raise HTTPException(401, "Wrong install password")

    def require_node(node_id: str, request: Request, authorization: str = Header(default="")) -> dict:
        token = authorization[7:] if authorization.lower().startswith("bearer ") else ""
        row = db.one("SELECT * FROM nodes WHERE id=?", (node_id,))
        if not row or not token or not secrets.compare_digest(row["token_hash"], pki.fast_hash(token)):
            limiter.fail(client_ip(request))
            raise HTTPException(401, "Invalid node token")
        db.x("UPDATE nodes SET last_seen=? WHERE id=?", (time.time(), node_id))
        node = dict(row)
        node["roles"] = [r["role"] for r in db.q("SELECT role FROM node_roles WHERE node_id=?", (node_id,))]
        return node

    def require_any_node(request: Request, authorization: str = Header(default=""),
                         x_node_id: str = Header(default="")) -> dict:
        return require_node(x_node_id, request, authorization)

    sessions: dict[str, tuple[str, float]] = {}   # token -> (role, expiry); in memory only
    SESSION_TTL = 8 * 3600
    COOKIE = "siem_session"

    def account_role(username: str, password: str) -> Optional[str]:
        """Check username + password against the hashes in the DB. Returns 'admin', 'viewer' or None."""
        for role in ("admin", "viewer"):
            name = db.meta_get(f"{role}_username") or role
            stored = db.meta_get(f"{role}_password_hash")
            if stored and secrets.compare_digest(username.encode(), name.encode()) \
                    and pki.verify_secret(password, stored):
                return role
        return None

    def session_role(request: Request) -> Optional[str]:
        tok = request.cookies.get(COOKIE, "")
        item = sessions.get(pki.fast_hash(tok)) if tok else None
        if item and item[1] > time.time():
            return item[0]
        return None

    def ui_user(request: Request, creds: Optional[HTTPBasicCredentials]) -> str:
        """Returns 'admin' or 'viewer'. Viewer is read-only: no node removal, no script export."""
        role = session_role(request)
        if role:
            return role
        ip = client_ip(request)
        if limiter.blocked(ip):
            raise HTTPException(429, "Too many wrong passwords, try again in 10 minutes")
        if creds:
            role = account_role(creds.username, creds.password)
            if role:
                return role
            limiter.fail(ip)
        raise HTTPException(401, "Sign-in required")

    def require_viewer(request: Request, creds: Optional[HTTPBasicCredentials] = Depends(basic)) -> str:
        return ui_user(request, creds)

    def require_admin(request: Request, creds: Optional[HTTPBasicCredentials] = Depends(basic)) -> str:
        user = ui_user(request, creds)
        if user != "admin":
            raise HTTPException(403, "The viewer account is read-only")
        return user

    @app.get("/login")
    def login_page() -> FileResponse:
        return FileResponse(STATIC_DIR / "login.html", headers={"Cache-Control": "no-store"})

    @app.post("/ui/login")
    async def ui_login(request: Request) -> JSONResponse:
        ip = client_ip(request)
        if limiter.blocked(ip):
            raise HTTPException(429, "Too many wrong passwords, try again in 10 minutes")
        try:
            body = await request.json()
            username, password = str(body.get("username", "")), str(body.get("password", ""))
        except Exception:
            raise HTTPException(400, "Invalid sign-in data")
        role = account_role(username, password)
        if not role:
            limiter.fail(ip)
            db.event("warn", f"Failed web sign-in from {ip}")
            raise HTTPException(401, "Wrong username or password")
        now = time.time()
        for k in [k for k, v in sessions.items() if v[1] < now]:
            sessions.pop(k, None)
        tok = secrets.token_urlsafe(32)
        sessions[pki.fast_hash(tok)] = (role, now + SESSION_TTL)
        db.event("info", f"Web sign-in ({role}) from {ip}")
        resp = JSONResponse({"ok": True, "role": role})
        resp.set_cookie(COOKIE, tok, max_age=SESSION_TTL, httponly=True, secure=True, samesite="strict", path="/")
        return resp

    @app.post("/ui/logout")
    def ui_logout(request: Request) -> JSONResponse:
        tok = request.cookies.get(COOKIE, "")
        if tok:
            sessions.pop(pki.fast_hash(tok), None)
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(COOKIE, path="/")
        return resp

    # --------------------------------------------------------------- helpers
    def role_rows() -> list[dict]:
        return [dict(r) for r in db.q(
            "SELECT nr.*, n.hostname, n.ip FROM node_roles nr JOIN nodes n ON n.id=nr.node_id "
            "ORDER BY nr.role, nr.ordinal")]

    def counted(rows: list[dict], role: str) -> int:
        return sum(1 for r in rows if r["role"] == role and r["requested"])

    def secret_allowed(node_roles: list[str], name: str) -> bool:
        if any(r in SECRET_SHARED.get(name, []) for r in node_roles):
            return True
        group = name.split("/", 1)[0]
        allowed = SECRET_GROUPS.get(group, [group])
        if allowed == "*":
            return True
        return any(r in allowed for r in node_roles)

    def wazuh_ready_counts(rows: list[dict]) -> tuple[bool, str]:
        parts, ok = [], True
        for r in WAZUH_ROLES:
            need, have = plan["roles"].get(r, 0), counted(rows, r)
            parts.append(f"{r} {have}/{need}")
            if need == 0 or have < need:
                ok = False
        return ok, ", ".join(parts)

    def compute_state() -> dict:
        rows = role_rows()
        nodes = [dict(n) for n in db.q("SELECT * FROM nodes ORDER BY registered_at")]
        health: dict[tuple, list[dict]] = {}
        for h in db.q("SELECT * FROM health"):
            health.setdefault((h["node_id"], h["role"]), []).append(dict(h))
        ports: dict[str, list[dict]] = {}
        for p in db.q("SELECT * FROM port_checks"):
            ports.setdefault(p["node_id"], []).append(dict(p))

        summary = []
        missing = []
        planned_roles = set(plan["roles"]) | {r["role"] for r in rows}
        for role in ROLE_IDS:
            if role not in planned_roles:
                continue
            need = plan["roles"].get(role, 0)
            reg = counted(rows, role)
            healthy = sum(1 for r in rows if r["role"] == role and r["status"] in STATUS_OK)
            total = sum(1 for r in rows if r["role"] == role)
            summary.append({"role": role, "title": ROLE_BY_ID[role]["title"], "planned": need,
                            "registered": reg, "total": total, "healthy": healthy})
            if reg < need:
                missing.append(f"{role} {reg}/{need}")

        node_views, any_failed, all_ok = [], False, bool(nodes)
        for n in nodes:
            nroles = [r for r in rows if r["node_id"] == n["id"]]
            role_views, n_ok = [], bool(nroles)
            for r in nroles:
                checks = health.get((n["id"], r["role"]), [])
                ok = r["status"] in STATUS_OK and bool(checks) and all(c["ok"] for c in checks)
                if r["status"] == "failed":
                    any_failed = True
                n_ok = n_ok and ok
                role_views.append({**{k: r[k] for k in ("role", "name", "ordinal", "status", "step",
                                                        "progress", "updated_at", "requested")},
                                   "ok": ok, "checks": checks})
            pchecks = ports.get(n["id"], [])
            if opts.get("bootstrap_port_checks"):
                expected = {p for r in nroles for p in ROLE_BY_ID[r["role"]]["check_ports"]}
                got = {p["port"]: p for p in pchecks}
                ports_ok = all(p in got and got[p]["ok"] for p in expected)
            else:
                ports_ok = True
            n_ok = n_ok and ports_ok
            all_ok = all_ok and n_ok
            node_views.append({**{k: n[k] for k in ("id", "hostname", "ip", "fqdn", "os", "registered_at",
                                                     "last_seen", "finalized_at")},
                               "roles": role_views, "ports": pchecks, "ports_ok": ports_ok, "ok": n_ok,
                               "opts": db.meta_get(f"node_opts/{n['id']}", {})})

        integ = [dict(r) for r in db.q("SELECT * FROM integrations ORDER BY name")]
        integ_ok = all(i["status"] in ("verified", "manual") for i in integ)
        all_ok = all_ok and integ_ok
        completed_at = db.meta_get("completed_at")
        if not nodes:
            state = "WAITING"
        elif missing:
            state = "WAITING_NODES"
        elif any_failed:
            state = "FAILED"
        elif all_ok:
            state = "COMPLETE"
        elif all(r["status"] in ("installed", "healthy", "unhealthy") for r in rows):
            state = "VERIFYING"
        else:
            state = "INSTALLING"
        if state == "COMPLETE" and not completed_at:
            completed_at = time.time()
            db.meta_set("completed_at", completed_at)
            db.event("info", "ALL NODES PASS. Cluster install complete.")
        elif completed_at and not missing:
            # Completed once: keep that state so the nodes can finish, even after they stop reporting
            state = "COMPLETE"
        return {"state": state, "completed_at": completed_at, "missing": missing, "integrations": integ,
                "summary": summary, "nodes": node_views, "plan": plan,
                "cluster_name": plan.get("cluster_name"), "now": time.time()}

    # ------------------------------------------------------- port checker
    def port_checker() -> None:
        while True:
            try:
                if opts.get("bootstrap_port_checks"):
                    rows = role_rows()
                    by_node: dict[str, dict] = {}
                    for r in rows:
                        d = by_node.setdefault(r["node_id"], {"ip": r["ip"], "ports": set(), "ready": True})
                        d["ports"].update(ROLE_BY_ID[r["role"]]["check_ports"])
                        if r["status"] not in ("installed", "healthy", "unhealthy"):
                            d["ready"] = False
                    for node_id, d in by_node.items():
                        if not d["ready"]:
                            continue
                        for port in sorted(d["ports"]):
                            ok, detail = True, "reachable"
                            try:
                                with socket.create_connection((d["ip"], port), timeout=3):
                                    pass
                            except OSError as e:
                                ok, detail = False, f"not reachable: {e}"
                            db.x("INSERT INTO port_checks(node_id,port,ok,detail,ts) VALUES(?,?,?,?,?) "
                                 "ON CONFLICT(node_id,port) DO UPDATE SET ok=excluded.ok, detail=excluded.detail, "
                                 "ts=excluded.ts", (node_id, port, int(ok), detail, time.time()))
            except Exception as e:  # never let the background thread die
                db.event("error", f"Port check thread error: {e}")
            time.sleep(20)

    if background:
        threading.Thread(target=port_checker, daemon=True).start()

    # ------------------------------------------------------------ public
    @app.get("/healthz")
    def healthz() -> dict:
        return {"ok": True}

    @app.get("/ca.crt")
    def get_ca() -> Response:
        return Response(ca_cert, media_type="application/x-pem-file")

    @app.get("/install.sh")
    def get_install(request: Request) -> PlainTextResponse:
        script = (node_dir / "install.sh").read_text()
        script = (script.replace("__BOOT_URL__", plan["bootstrap_url"])
                  .replace("__BOOT_PIN__", pki.spki_pin(server_cert))
                  .replace("__CA_SHA256__", hashlib.sha256(ca_cert).hexdigest()))
        db.event("info", f"install.sh downloaded by {client_ip(request)}")
        return PlainTextResponse(script, media_type="text/x-shellscript")

    # ------------------------------------------------ install-token APIs
    @app.get("/api/v1/plan", dependencies=[Depends(require_install_token)])
    def get_plan() -> dict:
        st = compute_state()
        roles = []
        for r in ROLES:
            if (r.get("test_only") and not opts.get("test_mode")) or r.get("auto"):
                continue
            s = next((x for x in st["summary"] if x["role"] == r["id"]), None)
            roles.append({"id": r["id"], "title": r["title"], "planned": plan["roles"].get(r["id"], 0),
                          "registered": s["registered"] if s else 0})
        n_fwd = plan["roles"].get("log-pipeline", 0)
        return {"cluster_name": plan.get("cluster_name"), "roles": roles, "options": opts,
                "state": st["state"],
                "forwarders": [ROLE_BY_ID["log-pipeline"]["name"].format(n=i) for i in range(1, n_fwd + 1)]}

    @app.post("/api/v1/register", dependencies=[Depends(require_install_token)])
    def register(body: dict, request: Request) -> dict:
        hostname = str(body.get("hostname", "")).strip()[:253]
        ip = str(body.get("ip", "")).strip()
        requested = [r for r in body.get("roles", []) if isinstance(r, str)]
        if not hostname or not ip or not requested:
            raise HTTPException(400, "Missing hostname, ip or role")
        try:
            socket.inet_aton(ip)
        except OSError:
            raise HTTPException(400, "Invalid IP (only IPv4 is supported)")
        for r in requested:
            if r not in ROLE_BY_ID:
                raise HTTPException(400, f"Unknown role: {r}")
            if ROLE_BY_ID[r].get("test_only") and not opts.get("test_mode"):
                raise HTTPException(400, f"Role {r} is only available in test_mode")

        with db.lock:
            existing = db.one("SELECT * FROM nodes WHERE hostname=? AND ip=?", (hostname, ip))
            node_id = existing["id"] if existing else str(uuid.uuid4())
            have = {r["role"]: dict(r) for r in db.q("SELECT * FROM node_roles WHERE node_id=?", (node_id,))}
            rows = role_rows()
            # Check the counts against the plan
            for r in requested:
                if r in have and have[r]["requested"]:
                    continue
                need = plan["roles"].get(r, 0)
                if need == 0 and not opts.get("allow_unplanned"):
                    raise HTTPException(409, f"Role {r} is not in the cluster plan")
                if need and counted(rows, r) >= need:
                    raise HTTPException(409, f"Role {r} already has the {need} machines planned")
                if r in WAZUH_ROLES and db.meta_get("wazuh_config_locked"):
                    raise HTTPException(409, "The Wazuh configuration has been generated, no more Wazuh nodes are accepted")
            final = list(dict.fromkeys(["common"] + list(have.keys()) + requested))
            # Log path: not shipped / through a forwarder (Vector) / straight to Wazuh (default)
            ls = body.get("log_shipping") or {}
            ship = ls.get("enabled", True) is not False
            via = str(ls.get("via") or "direct")
            n_fwd = plan["roles"].get("log-pipeline", 0)
            fwd_names = [ROLE_BY_ID["log-pipeline"]["name"].format(n=i) for i in range(1, n_fwd + 1)]
            if via != "direct" and via not in fwd_names:
                raise HTTPException(400, f"Forwarder {via} is not in the plan (available: {', '.join(fwd_names) or 'none'})")
            producer = not any(r in ("wazuh-server", "log-pipeline", "selftest") for r in final)
            if ship and producer:
                needs_agent = any(ROLE_BY_ID[r].get("needs_agent") for r in final)
                if via == "direct":
                    if (opts.get("agent_on_all_nodes") or needs_agent) and "wazuh-agent" not in final:
                        final.append("wazuh-agent")
                elif "log-shipper" not in final:
                    final.append("log-shipper")
            hard = body.get("hardening") or {}
            if hard.get("enabled"):
                for r in ("hardening", "hardening-post"):
                    if r not in final:
                        final.append(r)
            if plan["roles"].get("velociraptor") and "velociraptor-client" not in final \
                    and "velociraptor" not in final and "selftest" not in final:
                final.append("velociraptor-client")
            if "wazuh-server" in final and "wazuh-agent" in final:
                raise HTTPException(409, "Do not install the Wazuh agent on the same machine as the Wazuh manager")
            if "cloud-logs" in final and "wazuh-server" not in final:
                raise HTTPException(409, "cloud-logs runs on the Wazuh manager master: install it together with wazuh-server "
                                         "on the first manager (--role wazuh-server,cloud-logs)")
            # Port clashes
            used: dict[int, str] = {}
            for r in final:
                for p in ROLE_BY_ID[r]["ports"]:
                    if p in used:
                        raise HTTPException(409, f"Roles {r} and {used[p]} both use port {p}, "
                                                 "put them on two different machines")
                    used[p] = r

            token = pki.gen_token(32)
            now = time.time()
            if existing:
                db.x("UPDATE nodes SET token_hash=?, last_seen=?, os=?, fqdn=? WHERE id=?",
                     (pki.fast_hash(token), now, body.get("os"), body.get("fqdn"), node_id))
            else:
                db.x("INSERT INTO nodes(id,hostname,ip,fqdn,os,token_hash,registered_at,last_seen) "
                     "VALUES(?,?,?,?,?,?,?,?)",
                     (node_id, hostname, ip, body.get("fqdn"), body.get("os"), pki.fast_hash(token), now, now))
            for r in final:
                if r in have:
                    if r in requested and not have[r]["requested"]:
                        db.x("UPDATE node_roles SET requested=1 WHERE node_id=? AND role=?", (node_id, r))
                    continue
                used_ord = {x["ordinal"] for x in db.q("SELECT ordinal FROM node_roles WHERE role=?", (r,))}
                ordinal = 1
                while ordinal in used_ord:
                    ordinal += 1
                name = ROLE_BY_ID[r]["name"].format(n=ordinal)
                db.x("INSERT INTO node_roles(node_id,role,ordinal,name,requested,status,progress,updated_at) "
                     "VALUES(?,?,?,?,?,?,?,?)",
                     (node_id, r, ordinal, name, int(r in requested), "registered", 0, now))
            if db.meta_get("completed_at"):
                db.meta_del("completed_at")
        assigned = {r["role"]: {"name": r["name"], "ordinal": r["ordinal"]}
                    for r in db.q("SELECT * FROM node_roles WHERE node_id=?", (node_id,))}
        mode = body.get("deploy_mode") or "auto"
        if mode not in ("auto", "native", "docker"):
            mode = "auto"
        if mode == "auto":
            mode = "docker" if any(r in DOCKER_ROLES for r in assigned) else "native"
        if any(r in DOCKER_ROLES for r in assigned):
            mode = "docker"  # these roles only exist as Docker deployments
        hard = body.get("hardening") or {}
        hard = {"enabled": bool(hard.get("enabled")),
                "level": 2 if str(hard.get("level", opts.get("hardening_level", 1))) == "2" else 1,
                "ssh_key_only": bool(hard.get("ssh_key_only"))}
        open_ports = sorted({p for r in assigned for p in ROLE_BY_ID[r]["ports"]})
        log_shipping = {"enabled": ship, "via": via if ship else "none"}
        versions = "latest" if body.get("versions") == "latest" else "pinned"
        sources = [x for x in (body.get("sources") or []) if x in SOURCES]
        db.meta_set(f"node_opts/{node_id}", {"deploy_mode": mode, "hardening": hard, "log_shipping": log_shipping,
                                            "versions": versions, "sources": sources})
        db.event("info", f"Node {hostname} ({ip}) registered roles: {', '.join(final)}", node_id)
        return {"node_id": node_id, "node_token": token, "roles": assigned,
                "deploy_mode": mode, "hardening": hard, "open_ports": open_ports, "log_shipping": log_shipping,
                "versions": versions, "sources": sources, "order": [r for r in ROLE_IDS if r in assigned], "options": opts,
                "cluster_name": plan.get("cluster_name"), "bootstrap_url": plan["bootstrap_url"]}

    # ----------------------------------------------------------- node APIs
    @app.get("/api/v1/bundle.tar.gz")
    def get_bundle(node: dict = Depends(require_any_node)) -> Response:
        return Response(bundle, media_type="application/gzip", headers={"X-Bundle-SHA256": bundle_sha})

    @app.post("/api/v1/nodes/{node_id}/events")
    def post_event(node_id: str, body: dict, node: dict = Depends(require_node)) -> dict:
        role = body.get("role")
        if role and role not in node["roles"]:
            raise HTTPException(403, "The node does not have this role")
        level = body.get("level", "info")
        if level not in ("debug", "info", "warn", "error", "ok"):
            level = "info"
        msg = str(body.get("message", ""))
        if msg:
            db.event(level, msg, node_id, role, body.get("step"))
        if role and ("status" in body or "progress" in body or "step" in body):
            cur = db.one("SELECT * FROM node_roles WHERE node_id=? AND role=?", (node_id, role))
            status = body.get("status", cur["status"])
            if status not in ("registered", "installing", "waiting", "installed", "healthy", "unhealthy", "failed"):
                status = cur["status"]
            progress = int(body.get("progress", cur["progress"]) or 0)
            db.x("UPDATE node_roles SET status=?, step=?, progress=?, updated_at=? WHERE node_id=? AND role=?",
                 (status, body.get("step", cur["step"]), max(0, min(100, progress)), time.time(), node_id, role))
        return {"ok": True}

    @app.post("/api/v1/nodes/{node_id}/health")
    def post_health(node_id: str, body: dict, node: dict = Depends(require_node)) -> dict:
        role = body.get("role")
        if role not in node["roles"]:
            raise HTTPException(403, "The node does not have this role")
        checks = body.get("checks", [])
        now = time.time()
        with db.lock:
            db.x("DELETE FROM health WHERE node_id=? AND role=?", (node_id, role))
            for c in checks:
                db.x("INSERT OR REPLACE INTO health(node_id,role,name,ok,detail,ts) VALUES(?,?,?,?,?,?)",
                     (node_id, role, str(c.get("name"))[:200], int(bool(c.get("ok"))),
                      str(c.get("detail", ""))[:2000], now))
            all_ok = bool(checks) and all(c.get("ok") for c in checks)
            cur = db.one("SELECT status FROM node_roles WHERE node_id=? AND role=?", (node_id, role))
            if cur["status"] in ("installed", "healthy", "unhealthy"):
                db.x("UPDATE node_roles SET status=?, progress=100, updated_at=? WHERE node_id=? AND role=?",
                     ("healthy" if all_ok else "unhealthy", now, node_id, role))
        failed = [c["name"] for c in checks if not c.get("ok")]
        if failed and body.get("log", True):
            db.event("warn", f"Failing checks: {', '.join(failed)}", node_id, role, "health")
        return {"ok": all_ok}

    @app.post("/api/v1/nodes/{node_id}/cert")
    def post_cert(node_id: str, body: dict, node: dict = Depends(require_node)) -> dict:
        if ca_key is None:
            raise HTTPException(503, "The vault is locked")
        names = [node["hostname"]]
        if node.get("fqdn"):
            names.append(node["fqdn"])
        names += [r["name"] for r in db.q("SELECT name FROM node_roles WHERE node_id=?", (node_id,))]
        names += [str(x) for x in body.get("extra_dns", [])][:10]
        names.append("localhost")
        cert, key = pki.issue_cert(ca_cert, ca_key, node["hostname"], names, [node["ip"], "127.0.0.1"],
                                   rsa=bool(body.get("rsa")))
        db.x("INSERT INTO certs(node_id,common_name,cert_pem,issued_at) VALUES(?,?,?,?)",
             (node_id, node["hostname"], cert.decode(), time.time()))
        db.event("info", "Issued a TLS certificate to the node", node_id)
        return {"cert": cert.decode(), "key": key.decode(), "ca": ca_cert.decode()}

    @app.post("/api/v1/integrations")
    def post_integration(body: dict, node: dict = Depends(require_any_node)) -> dict:
        """Result of an integration flow check (e.g. agent -> Wazuh -> indexer).
        status: verified (data seen end to end), failed, pending, manual (a person must do a step)."""
        status = body.get("status")
        if status not in ("verified", "failed", "pending", "manual"):
            raise HTTPException(400, "invalid status")
        name = str(body.get("name", ""))[:200]
        if not name:
            raise HTTPException(400, "missing name")
        prev = db.one("SELECT status FROM integrations WHERE name=?", (name,))
        db.x("INSERT INTO integrations(name,source,target,status,detail,node_id,ts) VALUES(?,?,?,?,?,?,?) "
             "ON CONFLICT(name) DO UPDATE SET source=excluded.source, target=excluded.target, status=excluded.status, "
             "detail=excluded.detail, node_id=excluded.node_id, ts=excluded.ts",
             (name, body.get("source"), body.get("target"), status, db.redact(str(body.get("detail", "")))[:2000],
              node["id"], time.time()))
        if not prev or prev["status"] != status:
            lvl = {"verified": "ok", "failed": "warn", "manual": "warn"}.get(status, "info")
            db.event(lvl, f"Integration {name}: {status}. {body.get('detail', '')}", node["id"])
        return {"ok": True}

    @app.get("/api/v1/kv/{key:path}")
    def kv_get(key: str, node: dict = Depends(require_any_node)) -> dict:
        r = db.one("SELECT * FROM kv WHERE key=?", (key,))
        if not r:
            raise HTTPException(404, "not found")
        return {"key": key, "value": r["value"], "node_id": r["node_id"], "updated_at": r["updated_at"]}

    @app.put("/api/v1/kv/{key:path}")
    def kv_put(key: str, body: dict, create_only: int = 0, node: dict = Depends(require_any_node)) -> dict:
        with db.lock:
            if create_only and db.one("SELECT 1 FROM kv WHERE key=?", (key,)):
                raise HTTPException(409, "already exists")
            db.x("INSERT INTO kv(key,value,node_id,updated_at) VALUES(?,?,?,?) ON CONFLICT(key) DO UPDATE SET "
                 "value=excluded.value, node_id=excluded.node_id, updated_at=excluded.updated_at",
                 (key, str(body.get("value", "")), node["id"], time.time()))
        return {"ok": True}

    @app.get("/api/v1/secrets/{name:path}")
    def secret_get(name: str, generate: int = 0, alnum: int = 0, node: dict = Depends(require_any_node)) -> Response:
        if not secret_allowed(node["roles"], name):
            raise HTTPException(403, "The node may not read this secret")
        if db.key is None:
            raise HTTPException(503, "The vault is locked")
        with db.lock:
            val = db.secret_get(name)
            if val is None:
                if not generate:
                    raise HTTPException(404, "not found")
                n = max(16, min(64, generate))
                val = (pki.gen_alnum(n) if alnum else pki.gen_password(n)).encode()
                db.secret_put(name, val, node["id"])
                db.event("info", f"Generated secret {name}", node["id"])
        return Response(val, media_type="application/octet-stream")

    @app.put("/api/v1/secrets/{name:path}")
    async def secret_put(name: str, request: Request, create_only: int = 0,
                         node: dict = Depends(require_any_node)) -> dict:
        if not secret_allowed(node["roles"], name):
            raise HTTPException(403, "The node may not write this secret")
        if db.key is None:
            raise HTTPException(503, "The vault is locked")
        data = await request.body()
        if len(data) > 50 * 1024 * 1024:
            raise HTTPException(413, "too large")
        if not db.secret_put(name, data, node["id"], overwrite=not create_only):
            raise HTTPException(409, "already exists")
        db.event("info", f"Node stored secret {name}", node["id"])
        return {"ok": True}

    @app.get("/api/v1/cluster")
    def cluster(node: dict = Depends(require_any_node)) -> dict:
        st = compute_state()
        maybe_report(st)
        nodes = [{"hostname": n["hostname"], "ip": n["ip"], "fqdn": n["fqdn"],
                  "roles": {r["role"]: {"name": r["name"], "ordinal": r["ordinal"], "status": r["status"]}
                            for r in n["roles"]}} for n in st["nodes"]]
        return {"state": st["state"], "missing": st["missing"], "plan_roles": plan["roles"],
                "nodes": nodes, "options": opts}

    @app.get("/api/v1/wazuh/config.yml")
    def wazuh_config(node: dict = Depends(require_any_node)) -> PlainTextResponse:
        if not any(r in WAZUH_ROLES for r in node["roles"]):
            raise HTTPException(403, "Only Wazuh nodes may read this configuration")
        rows = role_rows()
        ok, detail = wazuh_ready_counts(rows)
        if not ok:
            raise HTTPException(409, f"Waiting for all Wazuh nodes: {detail}")
        db.meta_set("wazuh_config_locked", True)
        sec = {r: sorted([x for x in rows if x["role"] == r], key=lambda x: x["ordinal"]) for r in WAZUH_ROLES}
        lines = ["nodes:", "  indexer:"]
        for x in sec["wazuh-indexer"]:
            lines += [f"    - name: {x['name']}", f"      ip: \"{x['ip']}\""]
        lines.append("  server:")
        multi = len(sec["wazuh-server"]) > 1
        for x in sec["wazuh-server"]:
            lines += [f"    - name: {x['name']}", f"      ip: \"{x['ip']}\""]
            if multi:
                lines.append(f"      node_type: {'master' if x['ordinal'] == 1 else 'worker'}")
        lines.append("  dashboard:")
        for x in sec["wazuh-dashboard"]:
            lines += [f"    - name: {x['name']}", f"      ip: \"{x['ip']}\""]
        return PlainTextResponse("\n".join(lines) + "\n")

    @app.get("/api/v1/inventory")
    def inventory(node: dict = Depends(require_any_node)) -> dict:
        return build_inventory()

    @app.post("/api/v1/nodes/{node_id}/finalized")
    def finalized(node_id: str, node: dict = Depends(require_node)) -> dict:
        # Revoke the node token: from now on the node cannot call the bootstrap server
        db.x("UPDATE nodes SET finalized_at=?, token_hash='' WHERE id=?", (time.time(), node_id))
        db.event("ok", "Node finished installing and no longer depends on the bootstrap server", node_id)
        return {"ok": True}

    def build_inventory() -> dict:
        st = compute_state()
        kv = {r["key"]: r["value"] for r in db.q("SELECT key,value FROM kv WHERE key LIKE 'inventory/%'")}
        return {
            "cluster_name": plan.get("cluster_name"),
            "generated_at": time.time(),
            "state": st["state"],
            "completed_at": st["completed_at"],
            "nodes": [{"hostname": n["hostname"], "ip": n["ip"], "fqdn": n["fqdn"], "os": n["os"],
                       "roles": [{"role": r["role"], "name": r["name"], "status": r["status"],
                                  "ports": ROLE_BY_ID[r["role"]]["ports"]} for r in n["roles"]]}
                      for n in st["nodes"]],
            "facts": kv,
            "ca_sha256_fingerprint": pki.cert_fingerprint(ca_cert),
        }

    app.state.compute_state = compute_state
    app.state.build_inventory = build_inventory

    def save_report() -> Path:
        from . import report
        md, page = report.generate(app)
        d = data_dir / "reports"
        d.mkdir(exist_ok=True)
        (d / "deployment-report.md").write_text(md)
        (d / "deployment-report.html").write_text(page)
        return d

    def maybe_report(st: dict) -> None:
        """When the cluster completes for the first time, generate the deployment report (no secrets)."""
        if st["state"] == "COMPLETE" and db.meta_get("report_for") != st["completed_at"]:
            db.meta_set("report_for", st["completed_at"])
            save_report()
            db.event("ok", "Deployment report generated (Markdown + HTML), download it from the web UI or the handover package")

    app.state.save_report = save_report

    # ---------------------------------------------------------- admin UI
    @app.get("/")
    def index(request: Request, creds: Optional[HTTPBasicCredentials] = Depends(basic)) -> Response:
        try:
            ui_user(request, creds)
        except HTTPException as e:
            if e.status_code == 401:
                return RedirectResponse("/login", status_code=303)
            raise
        return FileResponse(STATIC_DIR / "index.html", headers={"Cache-Control": "no-store"})

    @app.get("/ui/api/state", dependencies=[Depends(require_viewer)])
    def ui_state() -> dict:
        st = compute_state()
        maybe_report(st)
        st["last_event_id"] = (db.one("SELECT MAX(id) AS m FROM events")["m"] or 0)
        return st

    @app.get("/ui/api/events", dependencies=[Depends(require_viewer)])
    def ui_events(after: int = 0, node_id: str = "", limit: int = 300) -> list[dict]:
        limit = max(1, min(limit, 2000))
        if node_id:
            rows = db.q("SELECT * FROM events WHERE id>? AND node_id=? ORDER BY id DESC LIMIT ?",
                        (after, node_id, limit))
        else:
            rows = db.q("SELECT * FROM events WHERE id>? ORDER BY id DESC LIMIT ?", (after, limit))
        return [dict(r) for r in reversed(rows)]

    @app.get("/ui/api/install-command", dependencies=[Depends(require_viewer)])
    def ui_install_cmd() -> dict:
        return install_commands(plan["bootstrap_url"], pki.spki_pin(server_cert))

    @app.get("/ui/api/report.{fmt}", dependencies=[Depends(require_viewer)])
    def ui_report(fmt: str) -> Response:
        from . import report
        md, page = report.generate(app)
        if fmt == "md":
            return Response(md, media_type="text/markdown",
                            headers={"Content-Disposition": 'attachment; filename="deployment-report.md"'})
        if fmt == "html":
            return Response(page, media_type="text/html")
        raise HTTPException(404, "md or html")

    @app.get("/ui/api/me")
    def ui_me(user: str = Depends(require_viewer)) -> dict:
        return {"user": user, "username": db.meta_get(f"{user}_username") or user, "is_admin": user == "admin"}

    @app.get("/ui/api/export/options", dependencies=[Depends(require_viewer)])
    def ui_export_options() -> dict:
        roles = [{"id": r["id"], "title": r["title"], "planned": plan["roles"].get(r["id"], 0),
                  "docker": r["id"] in DOCKER_ROLES}
                 for r in ROLES if not r.get("auto") and not (r.get("test_only") and not opts.get("test_mode"))]
        n_fwd = plan["roles"].get("log-pipeline", 0)
        return {"roles": roles, "groups": EXPORT_GROUPS,
                "sources": [{"id": k, "title": v["title"], "role": v["role"]} for k, v in SOURCES.items()],
                "forwarders": [ROLE_BY_ID["log-pipeline"]["name"].format(n=i) for i in range(1, n_fwd + 1)]}

    @app.get("/ui/api/export/script", dependencies=[Depends(require_admin)])
    def ui_export_script(mode: str = "combined", roles: str = "", group: str = "", harden: str = "ask",
                         level: int = 1, deploy_mode: str = "auto", ship_logs: str = "yes",
                         forwarder: str = "direct", versions: str = "pinned", sources: str = "") -> Response:
        data, filename, media = export_scripts(mode, roles, group, harden, level, deploy_mode, ship_logs, forwarder,
                                               versions, sources)
        db.event("info", f"Admin exported script: {filename}")
        return Response(data, media_type=media,
                        headers={"Content-Disposition": f'attachment; filename="{filename}"'})

    def export_scripts(mode: str, roles: str, group: str, harden: str, level: int,
                       deploy_mode: str, ship_logs: str = "yes", forwarder: str = "direct",
                       versions: str = "pinned", sources: str = "") -> tuple[bytes, str, str]:
        if versions not in ("pinned", "latest"):
            raise HTTPException(400, "versions must be pinned or latest")
        src = [x for x in sources.split(",") if x]
        bad = [x for x in src if x not in SOURCES]
        if bad:
            raise HTTPException(400, f"Unknown log sources: {', '.join(bad)}")
        n_fwd = plan["roles"].get("log-pipeline", 0)
        fwd_names = [ROLE_BY_ID["log-pipeline"]["name"].format(n=i) for i in range(1, n_fwd + 1)]
        if ship_logs not in ("ask", "yes", "no") or (forwarder != "direct" and forwarder not in fwd_names):
            raise HTTPException(400, f"ship_logs must be ask/yes/no; forwarder must be direct or one of {fwd_names}")
        if mode not in ("single", "combined", "all"):
            raise HTTPException(400, "mode must be single, combined or all")
        if harden not in ("ask", "yes", "no") or deploy_mode not in ("auto", "native", "docker") \
                or level not in (1, 2):
            raise HTTPException(400, "Invalid hardening or deploy_mode parameter")
        sel = [r for r in roles.split(",") if r] if roles else []
        if group:
            if group not in EXPORT_GROUPS:
                raise HTTPException(400, f"No group {group}")
            sel = list(dict.fromkeys(sel + EXPORT_GROUPS[group]))
        for r in sel:
            if r not in ROLE_BY_ID or ROLE_BY_ID[r].get("auto"):
                raise HTTPException(400, f"Invalid role: {r}")
        if mode != "all" and not sel:
            raise HTTPException(400, "Pick at least one role or one group")
        if mode == "combined":
            c = port_conflicts(sel)
            if c:
                raise HTTPException(409, f"Cannot combine: {c}. Export one script per role.")

        def render(role_list: list[str], m: str) -> bytes:
            script = (node_dir / "install.sh").read_text()
            script = (script.replace("__BOOT_URL__", plan["bootstrap_url"])
                      .replace("__BOOT_PIN__", pki.spki_pin(server_cert))
                      .replace("__CA_SHA256__", hashlib.sha256(ca_cert).hexdigest())
                      .replace("__EXPORT_ROLES__", ",".join(role_list))
                      .replace("__EXPORT_MODE__", m)
                      .replace("__EXPORT_HARDEN__", harden)
                      .replace("__EXPORT_CIS_LEVEL__", str(level))
                      .replace("__EXPORT_DEPLOY_MODE__", deploy_mode)
                      .replace("__EXPORT_SHIP_LOGS__", ship_logs)
                      .replace("__EXPORT_FORWARDER__", forwarder)
                      .replace("__EXPORT_VERSIONS__", versions)
                      .replace("__EXPORT_SOURCES__", ",".join(src)))
            b = build_bundle(node_dir, None if m == "all" else role_list)
            payload = base64.encodebytes(b).decode()
            return (script.rstrip("\n") + "\nexit 0\n__SIEM_BUNDLE_BELOW__\n" + payload).encode()

        cname = plan.get("cluster_name", "siem")
        if mode == "all":
            return render([], "all"), f"{cname}-install-all-in-one.sh", "text/x-shellscript"
        if mode == "combined" or len(sel) == 1:
            label = group or "-".join(sel)
            return render(sel, "combined" if len(sel) > 1 else "single"), \
                f"{cname}-install-{label}.sh", "text/x-shellscript"
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for r in sel:
                content = render([r], "single")
                ti = tarfile.TarInfo(f"{cname}-scripts/install-{r}.sh")
                ti.size, ti.mode, ti.mtime = len(content), 0o750, int(time.time())
                tar.addfile(ti, io.BytesIO(content))
        return buf.getvalue(), f"{cname}-install-scripts.tar.gz", "application/gzip"

    app.state.export_scripts = export_scripts

    @app.delete("/ui/api/nodes/{node_id}", dependencies=[Depends(require_admin)])
    def ui_delete_node(node_id: str) -> dict:
        n = db.one("SELECT * FROM nodes WHERE id=?", (node_id,))
        if not n:
            raise HTTPException(404, "no such node")
        db.x("DELETE FROM nodes WHERE id=?", (node_id,))
        db.meta_del("completed_at")
        db.event("warn", f"Admin removed node {n['hostname']} ({n['ip']}) from the list")
        return {"ok": True}

    @app.exception_handler(HTTPException)
    async def http_exc(request: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)

    return app


def install_commands(url: str, pin: str) -> dict:
    base = f"curl -fsS -k --pinnedpubkey 'sha256//{pin}' {url}/install.sh"
    return {
        "download_then_run": f"{base} -o /tmp/siem-install.sh && sudo bash /tmp/siem-install.sh",
        "pipe": f"{base} | sudo bash",
        "non_interactive": f"{base} -o /tmp/siem-install.sh && sudo SIEM_INSTALL_TOKEN_FILE=/root/siem-token "
                           "bash /tmp/siem-install.sh --role kafka --yes",
        "pin": pin,
    }
