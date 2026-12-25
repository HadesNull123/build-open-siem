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
import http.client
import io
import json
import os
import re
import secrets
import socket
import tarfile
import threading
import time
import zlib
import uuid
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from . import checks, design as wizard, handover, pki, remote, topology, vault
from .config import (ALWAYS_IN_BUNDLE, DEFAULT_OPTIONS, DOCKER_ROLES, EXISTING, EXPORT_GROUPS, GROUPS, NODE_DIR, PHASES,
                     EXPANSION_LOCKED, ROLE_BY_ID, ROLE_IDS, ROLES, SECRET_GROUPS, SECRET_SHARED, SOURCES,
                     USES_DOCKER, VIP_OPTIONS, WAZUH_ROLES, port_classes, wazuh5, wazuh_check_ports)
from .db import DB

STATUS_OK = {"healthy"}


def load_plan(data_dir: Path) -> dict:
    plan = json.loads((data_dir / "plan.json").read_text())
    opts = dict(DEFAULT_OPTIONS)
    opts.update(plan.get("options", {}))
    plan["options"] = opts
    plan["roles"] = {k: int(v) for k, v in plan.get("roles", {}).items() if k in ROLE_BY_ID}
    plan["open_roles"] = [r for r in plan.get("open_roles", []) if r in ROLE_BY_ID]
    plan["external"] = {k: v for k, v in plan.get("external", {}).items() if k in EXISTING}
    return plan


def provided_roles(plan: dict) -> list[str]:
    """Roles the operator already runs (brownfield): not installed, but integrations treat them as present."""
    out: list[str] = []
    for comp in plan.get("external", {}):
        out += EXISTING[comp]["replaces"]
    return out


def build_bundle(node_dir: Path, roles: Optional[list[str]] = None) -> bytes:
    """Bundle of lib + roles + versions.env. roles=None: every role; a list: only those roles (+ base roles)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for sub in ("lib", "versions.env"):
            p = node_dir / sub
            if p.exists():
                tar.add(str(p), arcname=sub)
        keep = None if roles is None else set(roles) | set(ALWAYS_IN_BUNDLE) | {"selftest"}
        if keep is not None and "wazuh-queue-consumer" in keep:
            keep.add("wazuh-server")   # the consumer reuses the manager role's queue step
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
    def role_check_ports(role: str) -> list[int]:
        return wazuh_check_ports(opts) if role == "wazuh-server" else ROLE_BY_ID[role]["check_ports"]

    bundle = build_bundle(node_dir)
    bundle_sha = hashlib.sha256(bundle).hexdigest()
    limiter = FailLimiter()
    basic = HTTPBasic(auto_error=False)

    app = FastAPI(title="SIEM bootstrap", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.db = db
    app.state.plan = plan
    app.state.ca_cert = ca_cert
    app.state.data_dir = data_dir

    CSRF_COOKIE = "siem_csrf"

    @app.middleware("http")
    async def csrf_guard(request: Request, call_next):
        """Double-submit CSRF check for the web session: a state-changing /ui request that carries the session
        cookie must echo the CSRF cookie in X-CSRF-Token. HTTP Basic (siemctl, scripts) carries no cookie."""
        if request.method not in ("GET", "HEAD", "OPTIONS") and request.url.path.startswith("/ui/") \
                and request.url.path != "/ui/login" and request.cookies.get("siem_session"):
            want = request.cookies.get(CSRF_COOKIE, "")
            if not want or not secrets.compare_digest(want, request.headers.get("x-csrf-token", "")):
                return JSONResponse({"detail": "Missing or wrong CSRF token: reload the page"}, status_code=403)
        return await call_next(request)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")   # the report preview is a same-origin iframe
        resp.headers.setdefault("Content-Security-Policy",
                                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
                                "img-src 'self' data:; connect-src 'self'; frame-src 'self'; frame-ancestors 'self'; "
                                "object-src 'none'; base-uri 'self'; form-action 'self'")
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        return resp

    def client_ip(request: Request) -> str:
        return request.client.host if request.client else "?"

    # ------------------------------------------------------------------ auth
    remote_tokens: dict[str, float] = {}

    def require_install_token(request: Request, x_install_token: str = Header(default="")) -> None:
        ip = client_ip(request)
        if limiter.blocked(ip):
            raise HTTPException(429, "Too many wrong passwords, try again in 10 minutes")
        # One-time install passwords minted for a remote install (memory only, revoked after the target)
        if x_install_token and remote_tokens.get(pki.fast_hash(x_install_token), 0) > time.time():
            return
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

    # ------------------------------------------------------------ web console (Next.js, server rendered)
    # The console runs as a Next.js server on the loopback interface (started by 'siemctl serve'); this server
    # terminates TLS and forwards the page requests to it. Signed-out visitors only reach /login and the assets.
    ui_url = urlparse(os.environ.get("SIEM_UI_URL", "http://127.0.0.1:3000"))
    PAGES = ("/", "/login", "/setup", "/install", "/tools", "/map", "/report", "/decommission")
    PASS_REQ = ("accept", "accept-language", "rsc", "next-router-state-tree", "next-router-prefetch", "next-url",
                "next-router-segment-prefetch", "next-hmr-refresh", "if-none-match", "user-agent")
    DROP_RESP = {"connection", "keep-alive", "transfer-encoding", "content-length", "server", "x-powered-by"}

    def proxy_ui(request: Request) -> Response:
        path = request.url.path
        public = path == "/login" or path.startswith("/_next/static/") or path == "/favicon.ico"
        if not public and not session_role(request):
            return RedirectResponse("/login", status_code=303)
        headers = {k: v for k, v in request.headers.items() if k.lower() in PASS_REQ}
        tok = request.cookies.get(COOKIE)
        if tok:
            headers["cookie"] = f"{COOKIE}={tok}"
        headers["host"] = request.headers.get("host", "localhost")
        headers["x-forwarded-proto"] = "https"
        target = path + (f"?{request.url.query}" if request.url.query else "")
        try:
            conn = http.client.HTTPConnection(ui_url.hostname or "127.0.0.1", ui_url.port or 3000, timeout=30)
            conn.request(request.method, target, headers=headers)
            r = conn.getresponse()
            body = r.read()
            out = Response(body, status_code=r.status)
            for k, v in r.getheaders():
                if k.lower() not in DROP_RESP:
                    out.headers.append(k, v)
            conn.close()
            return out
        except OSError:
            return PlainTextResponse("The web console is starting (or not running). The API and siemctl work meanwhile.",
                                     status_code=503)

    for _p in PAGES:
        app.add_api_route(_p, proxy_ui, methods=["GET", "HEAD"], include_in_schema=False)
    app.add_api_route("/_next/{rest:path}", proxy_ui, methods=["GET", "HEAD"], include_in_schema=False)
    app.add_api_route("/favicon.ico", proxy_ui, methods=["GET", "HEAD"], include_in_schema=False)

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
        resp.set_cookie(CSRF_COOKIE, secrets.token_urlsafe(24), max_age=SESSION_TTL, httponly=False, secure=True,
                        samesite="strict", path="/")
        return resp

    @app.post("/ui/logout")
    def ui_logout(request: Request) -> JSONResponse:
        tok = request.cookies.get(COOKIE, "")
        if tok:
            sessions.pop(pki.fast_hash(tok), None)
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(COOKIE, path="/")
        resp.delete_cookie(CSRF_COOKIE, path="/")
        return resp

    # --------------------------------------------------------------- helpers
    def role_rows() -> list[dict]:
        return [dict(r) for r in db.q(
            "SELECT nr.*, n.hostname, n.ip FROM node_roles nr JOIN nodes n ON n.id=nr.node_id "
            "ORDER BY nr.role, nr.ordinal")]

    def counted(rows: list[dict], role: str) -> int:
        return sum(1 for r in rows if r["role"] == role and r["requested"])

    def secret_allowed(node_roles: list[str], name: str, write: bool = False) -> bool:
        # Wazuh 5 enrollment tokens: written by the master manager only, read by every machine (an agent enrolls
        # with the token of the manager it dials; the token pins the Wazuh CA, so nobody else may replace it)
        if name.startswith("wazuh/enrollment_token/"):
            return "wazuh-server" in node_roles if write else True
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
                expected = {p for r in nroles for p in role_check_ports(r["role"])}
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
                        d["ports"].update(role_check_ports(r["role"]))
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

        d = db.meta_get("design")
        if d and not d.get("applied_at"):
            raise HTTPException(409, "The setup wizard is not finished: lock every stage and apply the plan in the web UI "
                                     "or with 'siemctl design apply'")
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
                if need == 0 and r in plan.get("open_roles", []):
                    continue
                if need == 0 and not opts.get("allow_unplanned"):
                    raise HTTPException(409, f"Role {r} is not in the cluster plan")
                if need and counted(rows, r) >= need:
                    raise HTTPException(409, f"Role {r} already has the {need} machines planned")
                if r in WAZUH_ROLES and db.meta_get("wazuh_config_locked"):
                    raise HTTPException(409, "The Wazuh configuration has been generated, no more Wazuh nodes are accepted")
                if r in EXPANSION_LOCKED and db.meta_get("restored_from"):
                    raise HTTPException(409, f"Role {r} cannot join a cluster restored from a handover package: it joins a "
                                             "running cluster with its own certificates or quorum. Follow the project's "
                                             "own procedure to add it (see docs/user-guide.md, 'Adding machines later')")
            final = list(dict.fromkeys(["common"] + list(have.keys()) + requested))
            # Log path: not shipped / through a forwarder (Vector) / straight to Wazuh (default)
            ls = body.get("log_shipping") or {}
            ship = ls.get("enabled", True) is not False
            via = str(ls.get("via") or "auto")
            n_fwd = plan["roles"].get("log-pipeline", 0)
            fwd_names = [ROLE_BY_ID["log-pipeline"]["name"].format(n=i) for i in range(1, n_fwd + 1)]
            if via == "auto":
                # Default: through the queue (a forwarder, then Kafka) whenever the plan has forwarders, spread
                # over them by host name; straight to Wazuh only when there is no forwarder
                via = fwd_names[zlib.crc32(str(body.get("hostname", "")).encode()) % len(fwd_names)] if fwd_names else "direct"
            if via != "direct" and via not in fwd_names:
                raise HTTPException(400, f"Forwarder {via} is not in the plan (available: {', '.join(fwd_names) or 'none'})")
            producer = not any(r in ("wazuh-server", "log-pipeline", "selftest") for r in final)
            if ship and producer:
                # The Wazuh agent keeps file integrity, configuration checks, inventory and active response
                # (its own protocol, no queue possible); log lines go through the log shipper and the queue
                # when a forwarder is used, so they are not sent twice
                needs_agent = any(ROLE_BY_ID[r].get("needs_agent") for r in final)
                if (opts.get("agent_on_all_nodes") or needs_agent) and "wazuh-agent" not in final:
                    final.append("wazuh-agent")
                if via != "direct" and "log-shipper" not in final:
                    final.append("log-shipper")
            hard = body.get("hardening") or {}
            if hard.get("enabled"):
                for r in ("hardening", "hardening-post"):
                    if r not in final:
                        final.append(r)
            fw = body.get("firewall") or {}
            if fw.get("enabled"):
                try:
                    import ipaddress
                    ipaddress.ip_network(str(fw.get("admin_cidr", "")), strict=False)
                except ValueError:
                    raise HTTPException(400, "firewall.admin_cidr must be a network such as 10.10.0.0/24")
                if "firewall" not in final:
                    final.append("firewall")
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
                # A finished machine that registers again (re-run, or --refresh after machines were added) is
                # active until it finishes again
                db.x("UPDATE nodes SET token_hash=?, last_seen=?, os=?, fqdn=?, finalized_at=NULL WHERE id=?",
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
        pc_opts = dict(opts, _plan_roles=plan["roles"], _external_kafka=bool(plan.get("external", {}).get("kafka")))
        pclasses = port_classes(list(assigned), pc_opts)
        open_ports = sorted({p for v in pclasses.values() for p in v} - {9100})
        log_shipping = {"enabled": ship, "via": via if ship else "none"}
        versions = "latest" if body.get("versions") == "latest" else "pinned"
        sources = [x for x in (body.get("sources") or []) if x in SOURCES]
        fw = body.get("firewall") or {}
        fw = {"enabled": bool(fw.get("enabled")), "admin_cidr": str(fw.get("admin_cidr", "")) if fw.get("enabled") else ""}
        db.meta_set(f"node_opts/{node_id}", {"deploy_mode": mode, "hardening": hard, "log_shipping": log_shipping,
                                            "versions": versions, "sources": sources, "firewall": fw})
        db.event("info", f"Node {hostname} ({ip}) registered roles: {', '.join(final)}", node_id)
        return {"node_id": node_id, "node_token": token, "roles": assigned,
                "deploy_mode": mode, "uses_docker": mode == "docker" or any(r in USES_DOCKER for r in assigned),
                "hardening": hard, "firewall": fw, "open_ports": open_ports, "port_classes": pclasses,
                "manager_syslog": 514 in pclasses["intake"], "log_shipping": log_shipping,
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
        # A machine that may hold a floating address also gets it in its certificate (decided here from the
        # plan, never from the request, so a node cannot obtain a certificate for another machine's address)
        ips = [node["ip"], "127.0.0.1"]
        node_roles = {r["role"] for r in db.q("SELECT role FROM node_roles WHERE node_id=?", (node_id,))}
        for role, opt in VIP_OPTIONS.items():
            if role in node_roles and opts.get(opt):
                ips.append(str(opts[opt]))
        cert, key = pki.issue_cert(ca_cert, ca_key, node["hostname"], names, ips,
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
        if not secret_allowed(node["roles"], name, write=True):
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
                "provided_roles": provided_roles(plan), "external": plan.get("external", {}),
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
        # Wazuh 5's installation assistant names the section "manager", Wazuh 4's "server"
        lines.append("  manager:" if wazuh5(opts) else "  server:")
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

    # ------------------------------------------------------- setup wizard
    def design_get() -> dict:
        d = db.meta_get("design")
        if not d:
            d = wizard.from_plan(plan, plan.get("tier", plan.get("preset", "small")))
            db.meta_set("design", d)
        # the HA stage checks whether roles with several machines have their floating address set
        d["vips"] = {o: opts.get(o, "") for o in VIP_OPTIONS.values()}
        # the core and module stages check what Wazuh 5 cannot do yet (option wazuh_major)
        d["wazuh_major"] = opts.get("wazuh_major") or "4.14"
        d["log_path"] = opts.get("log_path") or "auto"
        return d

    def design_save(d: dict) -> dict:
        d["updated_at"] = time.time()
        db.meta_set("design", d)
        return wizard.public(d)

    def need_editable(d: dict, what: str) -> None:
        if not wizard.editable(d, what):
            raise HTTPException(409, f"The stage of {what} is locked: unlock it first (later stages unlock too)")

    def registered_counts() -> dict[str, int]:
        rows = role_rows()
        return {r: counted(rows, r) for r in ROLE_IDS}

    @app.get("/ui/api/catalogue", dependencies=[Depends(require_viewer)])
    def ui_catalogue() -> dict:
        return {"groups": wizard.catalogue(), "packages": wizard.PACKAGES, "minimal_why": wizard.MINIMAL_WHY}

    @app.get("/ui/api/design", dependencies=[Depends(require_viewer)])
    def ui_design() -> dict:
        return wizard.public(design_get())

    @app.post("/ui/api/design/tier", dependencies=[Depends(require_admin)])
    def ui_design_tier(body: dict) -> dict:
        d = design_get()
        tier = str(body.get("tier", ""))
        if tier not in wizard.TIERS:
            raise HTTPException(400, f"Tier must be one of {', '.join(wizard.TIERS)}")
        need_editable(d, "core")
        fresh = wizard.new_design(tier, d["package"])
        d["tier"] = tier
        for r, n in fresh["counts"].items():
            if wizard.editable(d, r):
                d["counts"][r] = n
        return design_save(d)

    @app.post("/ui/api/design/counts", dependencies=[Depends(require_admin)])
    def ui_design_counts(body: dict) -> dict:
        d = design_get()
        for r, n in body.items():
            if r not in d["counts"]:
                raise HTTPException(400, f"Unknown or host-side role: {r}")
            need_editable(d, r)
            try:
                n = int(n)
            except (TypeError, ValueError):
                raise HTTPException(400, f"{r}: count must be a number")
            if not 0 <= n <= 99:
                raise HTTPException(400, f"{r}: count must be between 0 and 99")
            d["counts"][r] = n
        if any(wizard.stage_of(r) == "modules" for r in body):
            d["package"] = "custom"
        added = wizard.resolve_requires(d) if d["package"] == "custom" else []
        out = design_save(d)
        out["added"] = added
        return out

    @app.post("/ui/api/design/package", dependencies=[Depends(require_admin)])
    def ui_design_package(body: dict) -> dict:
        d = design_get()
        pkg = str(body.get("package", ""))
        if pkg not in wizard.PACKAGES:
            raise HTTPException(400, "Package must be minimal, full or custom")
        need_editable(d, "modules")
        d["package"] = pkg
        d["counts"].update(wizard.package_counts(d["tier"], pkg, d["counts"]))
        if pkg == "full":
            d["host_roles"] = wizard.selectable_host_roles()
        elif pkg == "minimal":
            d["host_roles"] = []
        return design_save(d)

    @app.post("/ui/api/design/host-roles", dependencies=[Depends(require_admin)])
    def ui_design_host_roles(body: dict) -> dict:
        d = design_get()
        need_editable(d, "modules")
        roles = [r for r in body.get("roles", []) if r in wizard.selectable_host_roles()]
        d["host_roles"] = roles
        d["package"] = "custom"
        added = wizard.resolve_requires(d)
        out = design_save(d)
        out["added"] = added
        return out

    @app.post("/ui/api/design/existing/{comp}", dependencies=[Depends(require_admin)])
    def ui_design_existing(comp: str, body: dict) -> dict:
        if comp not in EXISTING:
            raise HTTPException(404, "Unknown component")
        d = design_get()
        need_editable(d, EXISTING[comp]["stage"])
        if not body.get("enabled", True):
            d["existing"].pop(comp, None)
            d["checks"].pop(comp, None)
            for f in d.get("existing_secrets", {}).pop(comp, []):
                db.x("DELETE FROM secrets WHERE name=?", (f"external/{comp}/{f}",))
            db.event("info", f"Wizard: {comp} will be installed (not an existing one)")
            return design_save(d)
        params, sec = d["existing"].get(comp, {}), set(d.get("existing_secrets", {}).get(comp, []))
        given = body.get("params") or {}
        for f in EXISTING[comp]["fields"]:
            if f["id"] not in given:
                if f["id"] not in params and f.get("default") and f["type"] != "secret":
                    params[f["id"]] = f["default"]
                continue
            v = given[f["id"]]
            if f["type"] == "secret":
                if v:
                    if db.key is None:
                        raise HTTPException(503, "The vault is locked")
                    db.secret_put(f"external/{comp}/{f['id']}", str(v).encode(), "wizard")
                    sec.add(f["id"])
                continue
            if f["type"] == "list":
                v = [x.strip() for x in (v if isinstance(v, list) else str(v).split(",")) if x.strip()]
            elif f["type"] == "url":
                v = str(v).strip()
                if v and not v.startswith(("https://", "http://")):
                    raise HTTPException(400, f"{f['label']}: give a full URL (https://...)")
            elif f["type"] == "pem":
                v = str(v).strip()
                if v and "-----BEGIN CERTIFICATE-----" not in v:
                    raise HTTPException(400, f"{f['label']}: paste a PEM certificate")
            else:
                v = str(v).strip()[:500]
            params[f["id"]] = v
        d["existing"][comp] = params
        d.setdefault("existing_secrets", {})[comp] = sorted(sec)
        d["checks"].pop(comp, None)
        db.event("info", f"Wizard: using an existing {EXISTING[comp]['title']}")
        return design_save(d)

    @app.post("/ui/api/design/existing/{comp}/check", dependencies=[Depends(require_admin)])
    def ui_design_existing_check(comp: str) -> dict:
        d = design_get()
        if comp not in d.get("existing", {}):
            raise HTTPException(404, "This component is not marked as existing")
        if db.key is None:
            raise HTTPException(503, "The vault is locked")

        def secret(name: str) -> str:
            v = db.secret_get(f"external/{comp}/{name}")
            return v.decode() if v else ""
        try:
            results = checks.run(comp, d["existing"][comp], secret)
        except Exception as e:  # a malformed parameter must not crash the API
            results = [(False, f"check failed: {type(e).__name__}: {e}")]
        ok = bool(results) and all(r[0] for r in results)
        d["checks"][comp] = {"ok": ok, "ts": time.time(), "results": [{"ok": a, "detail": db.redact(b)} for a, b in results]}
        db.event("info" if ok else "warn", f"Wizard: connection check of the existing {comp}: {'passed' if ok else 'failed'}")
        return design_save(d)

    @app.get("/ui/api/design/existing/{comp}/settings", dependencies=[Depends(require_viewer)])
    def ui_design_existing_settings(comp: str) -> dict:
        d = design_get()
        if comp not in d.get("existing", {}):
            raise HTTPException(404, "This component is not marked as existing")
        st = compute_state()
        nodes = [{"hostname": n["hostname"], "ip": n["ip"], "roles": [r["role"] for r in n["roles"]]} for n in st["nodes"]]
        return {"component": comp, "title": EXISTING[comp]["title"],
                "blocks": checks.settings(comp, d["existing"][comp], nodes, ca_cert.decode())}

    @app.post("/ui/api/design/spof", dependencies=[Depends(require_admin)])
    def ui_design_spof(body: dict) -> dict:
        d = design_get()
        need_editable(d, "ha")
        known = {x["id"] for x in wizard.spofs(d)}
        want = body.get("accept", [])
        d["accepted_spof"] = sorted(known) if want == ["all"] else [x for x in want if x in known]
        return design_save(d)

    @app.post("/ui/api/design/stage/{stage}/{action}", dependencies=[Depends(require_admin)])
    def ui_design_stage(stage: str, action: str) -> dict:
        if stage not in wizard.STAGE_IDS or action not in ("lock", "unlock"):
            raise HTTPException(404, "Unknown stage or action")
        d = design_get()
        if action == "unlock":
            if d.get("applied_at") and db.q("SELECT 1 FROM nodes LIMIT 1"):
                db.event("warn", f"Wizard: stage {stage} unlocked after nodes registered; registration pauses until the plan is applied again")
            wizard.unlock(d, stage)
            return design_save(d)
        ok, errs, warns = wizard.lock(d, stage)
        if not ok:
            raise HTTPException(409, "; ".join(errs))
        db.event("info", f"Wizard: stage {stage} locked")
        out = design_save(d)
        out["warnings_on_lock"] = warns
        return out

    NETWORK_OPTIONS = ("trusted_cidr", "cluster_cidr", "admin_cidr")

    @app.get("/ui/api/design/options", dependencies=[Depends(require_viewer)])
    def ui_design_options_get() -> dict:
        return {k: opts.get(k) or "" for k in NETWORK_OPTIONS + tuple(VIP_OPTIONS.values())} | \
            {"live_versions": opts.get("live_versions") or {}, "machines_installed": bool(db.q("SELECT 1 FROM nodes LIMIT 1")),
             "wazuh_major": opts.get("wazuh_major") or "4.14", "wazuh_major_locked": wazuh_major_locked()}

    def wazuh_major_locked() -> bool:
        """The Wazuh major version is fixed once a Wazuh machine has registered (or config.yml was handed out)."""
        return bool(db.meta_get("wazuh_config_locked")) or bool(
            db.q("SELECT 1 FROM node_roles WHERE role IN ('wazuh-indexer','wazuh-server','wazuh-dashboard') LIMIT 1"))

    @app.post("/ui/api/design/options", dependencies=[Depends(require_admin)])
    def ui_design_options(body: dict) -> dict:
        """Network options (trusted_cidr, cluster_cidr, admin_cidr), floating addresses (intake_vip, dashboard_vip)
        and the Wazuh version running on the cluster."""
        import ipaddress
        changed = {}
        for k, v in body.items():
            v = str(v).strip()
            if k in NETWORK_OPTIONS:
                if v or k == "trusted_cidr":
                    try:
                        net = ipaddress.ip_network(v, strict=False)
                    except ValueError:
                        raise HTTPException(400, f"{k} must be a network such as 10.20.0.0/24")
                    if net.version != 4:
                        raise HTTPException(400, f"{k}: only IPv4 networks are supported")
                    v = str(net)
                changed[k] = v
            elif k in VIP_OPTIONS.values():
                if v:
                    try:
                        addr = ipaddress.ip_address(v)
                    except ValueError:
                        raise HTTPException(400, f"{k} must be a single IPv4 address such as 10.20.0.50")
                    if addr.version != 4:
                        raise HTTPException(400, f"{k}: only IPv4 addresses are supported")
                    if db.one("SELECT 1 FROM nodes WHERE ip=?", (v,)):
                        raise HTTPException(400, f"{k} {v} is already a machine's address: pick a free one")
                    other = [o for o in VIP_OPTIONS.values() if o != k and opts.get(o) == v]
                    if other:
                        raise HTTPException(400, f"{k} {v} is already used by {other[0]}")
                changed[k] = v
            elif k == "wazuh_major":
                if v not in ("4.14", "5.0"):
                    raise HTTPException(400, "wazuh_major must be 4.14 or 5.0")
                if v != (opts.get("wazuh_major") or "4.14") and wazuh_major_locked():
                    raise HTTPException(409, "Wazuh machines are already registered: the Wazuh version cannot change. "
                                             "Wazuh 5 has no in-place upgrade from 4.x; build a new cluster and move the "
                                             "agents (docs/user-guide.md, Wazuh 5)")
                changed[k] = v
            elif k == "wazuh_version":
                major = "5" if wazuh5(opts) else "4"
                if v and not re.fullmatch(major + r"\.\d+\.\d+", v):
                    raise HTTPException(400, f"wazuh_version must be a Wazuh {major}.x version such as "
                                             f"{'5.0.0' if major == '5' else '4.14.12'} (the cluster runs Wazuh {major})")
                changed["live_versions"] = dict(opts.get("live_versions") or {}, wazuh=v) if v else \
                    {x: y for x, y in (opts.get("live_versions") or {}).items() if x != "wazuh"}
            else:
                raise HTTPException(400, f"Unknown option {k} (allowed: {', '.join(NETWORK_OPTIONS + tuple(VIP_OPTIONS.values()))}, wazuh_major, wazuh_version)")
        opts.update(changed)
        disk = json.loads((data_dir / "plan.json").read_text())
        disk.setdefault("options", {}).update(changed)
        tmp = data_dir / "plan.json.tmp"
        tmp.write_text(json.dumps(disk, indent=2))
        tmp.replace(data_dir / "plan.json")
        if changed:
            db.event("info", "Options changed: " + ", ".join(f"{k}={v}" for k, v in changed.items()))
            if db.q("SELECT 1 FROM nodes LIMIT 1"):
                db.event("warn", "Machines are already installed: run install.sh --refresh --force on them to apply "
                                 "new network options to their firewall")
        if any(k in VIP_OPTIONS.values() for k in changed) and db.q("SELECT 1 FROM nodes LIMIT 1"):
            db.event("warn", "Floating address changed: run install.sh --refresh on the forwarders or dashboards, and "
                             "install.sh --renew-cert on the forwarders so their certificate names the new address")
        return {k: opts.get(k) for k in NETWORK_OPTIONS + tuple(VIP_OPTIONS.values()) + ("live_versions", "wazuh_major")}

    @app.post("/ui/api/design/apply", dependencies=[Depends(require_admin)])
    def ui_design_apply() -> dict:
        d = design_get()
        if not all(d["locked"].get(s) for s in wizard.STAGE_IDS):
            raise HTTPException(409, "Lock every stage first")
        new = wizard.to_plan(d)
        have = registered_counts()
        for r, n in have.items():
            if r in ("common", "hardening", "hardening-post", "log-shipper", "velociraptor-client", "selftest"):
                continue
            if n and r not in new["open_roles"] and new["roles"].get(r, 0) < n:
                raise HTTPException(409, f"{n} machine(s) already registered with {r}: the plan cannot go below that")
        if db.meta_get("wazuh_config_locked"):
            for r in WAZUH_ROLES:
                if new["roles"].get(r, 0) != plan["roles"].get(r, 0):
                    raise HTTPException(409, "The Wazuh configuration was generated: the Wazuh counts cannot change any more")
        if db.meta_get("restored_from"):
            for r in sorted(EXPANSION_LOCKED):
                if new["roles"].get(r, 0) > plan["roles"].get(r, 0):
                    raise HTTPException(409, f"This cluster was restored from a handover package: {r} machines cannot be "
                                             "added by the installer (see docs/user-guide.md, 'Adding machines later')")
        if db.key is None and new["external"]:
            raise HTTPException(503, "The vault is locked")
        # Hand the existing components to the nodes the same way the bundled ones publish themselves
        ext = new["external"]

        def sec(comp: str, f: str) -> str:
            v = db.secret_get(f"external/{comp}/{f}")
            return v.decode() if v else ""

        def kv_set(key: str, value: str) -> None:
            db.x("INSERT INTO kv(key,value,node_id,updated_at) VALUES(?,?,?,?) ON CONFLICT(key) DO UPDATE SET "
                 "value=excluded.value, node_id=excluded.node_id, updated_at=excluded.updated_at",
                 (key, value, "wizard", time.time()))
        if "kafka" in ext:
            kv_set("kafka/bootstrap", ",".join(ext["kafka"]["bootstrap_servers"]))
        if "object-store" in ext:
            o = ext["object-store"]
            arch = (f"SIEM_ARCHIVE_S3_ENDPOINT={o['endpoint']}\nSIEM_ARCHIVE_S3_BUCKET={o['archive_bucket']}\n"
                    f"SIEM_ARCHIVE_S3_REGION={o.get('region') or 'us-east-1'}\nAWS_ACCESS_KEY_ID={sec('object-store', 'access_key')}\n"
                    f"AWS_SECRET_ACCESS_KEY={sec('object-store', 'secret_key')}\n")
            snap = (f"BUCKET={o['snapshot_bucket']}\nENDPOINT={o['endpoint']}\nKEY={sec('object-store', 'access_key')}\n"
                    f"SECRET={sec('object-store', 'secret_key')}\n")
            db.secret_put("log-pipeline/archive_s3.env", arch.encode(), "wizard")
            db.secret_put("wazuh/snapshot_s3.env", snap.encode(), "wizard")
        if "misp" in ext:
            kv_set("integration/misp_url", ext["misp"]["url"].rstrip("/"))
            db.secret_put("misp/api_key", sec("misp", "api_key").encode(), "wizard")
        if "dfir-iris" in ext:
            kv_set("integration/iris_url", ext["dfir-iris"]["url"].rstrip("/"))
            db.secret_put("dfir-iris/api_key", sec("dfir-iris", "api_key").encode(), "wizard")
        if "shuffle" in ext:
            kv_set("integration/shuffle_url", ext["shuffle"]["webhook_url"])
        if "keycloak" in ext:
            kv_set("keycloak/realm_ready", ext["keycloak"]["issuer_url"].rstrip("/"))
            if sec("keycloak", "grafana_client_secret"):
                db.secret_put("keycloak/grafana_client_secret", sec("keycloak", "grafana_client_secret").encode(), "wizard")
        plan["roles"].clear()
        plan["roles"].update(new["roles"])
        plan["open_roles"] = new["open_roles"]
        plan["external"] = ext
        plan["package"], plan["tier"] = new["package"], new["tier"]
        disk = {k: v for k, v in plan.items() if k != "options"}
        disk["options"] = {k: v for k, v in opts.items() if DEFAULT_OPTIONS.get(k, object()) != v}
        tmp = data_dir / "plan.json.tmp"
        tmp.write_text(json.dumps(disk, indent=2))
        tmp.replace(data_dir / "plan.json")
        d["applied_at"] = time.time()
        db.event("info", f"Wizard: plan applied ({d['package']} package, {sum(new['roles'].values())} role instances, "
                         f"{len(ext)} existing components)")
        return design_save(d)

    # ---------------------------------------------------------- admin UI
    def expansion_refresh() -> list[dict]:
        """Finished machines that must run 'install.sh --refresh' because machines were added after they finished."""
        import ipaddress
        rows = role_rows()
        nodes = [dict(n) for n in db.q("SELECT * FROM nodes")]
        roles_of = {n["id"]: {r["role"]: r for r in rows if r["node_id"] == n["id"]} for n in nodes}
        cnet = None
        try:
            cnet = ipaddress.ip_network(opts.get("cluster_cidr") or "", strict=False) if opts.get("cluster_cidr") else None
        except ValueError:
            cnet = None
        out = []
        for f in nodes:
            if not f["finalized_at"]:
                continue
            later = [n for n in nodes if n["id"] != f["id"] and n["registered_at"] > f["finalized_at"]]
            if not later:
                continue
            fr, why = roles_of[f["id"]], []
            for n in later:
                nr = roles_of[n["id"]]
                if "kafka" in fr and fr["kafka"]["ordinal"] == 1 and \
                        set(nr) & {"log-pipeline", "wazuh-server", "wazuh-queue-consumer", "selftest"}:
                    why.append(f"Kafka access (ACLs) for {n['hostname']}")
                fw = (db.meta_get(f"node_opts/{f['id']}", {}) or {}).get("firewall") or {}
                if fw.get("enabled") and not (cnet and ipaddress.ip_address(n["ip"]) in cnet):
                    why.append(f"host firewall: allow {n['hostname']} ({n['ip']})")
                if "monitoring" in fr:
                    why.append(f"Prometheus: scrape {n['hostname']}")
                if "wazuh-server" in fr:
                    for m in ("misp", "dfir-iris", "shuffle"):
                        if m in nr:
                            why.append(f"Wazuh: wire in {m} on {n['hostname']}")
                if "keycloak" in fr and "monitoring" in nr:
                    why.append(f"Keycloak: SSO client for Grafana on {n['hostname']}")
            if why:
                out.append({"hostname": f["hostname"], "ip": f["ip"], "why": list(dict.fromkeys(why))})
        return out

    @app.get("/ui/api/expansion", dependencies=[Depends(require_viewer)])
    def ui_expansion() -> dict:
        return {"restored_from": db.meta_get("restored_from"), "live_versions": opts.get("live_versions") or {},
                "refresh": expansion_refresh()}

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
        roles = [{"id": r["id"], "title": r["title"], "label": r["label"], "desc": r["desc"], "group": r["group"],
                  "planned": plan["roles"].get(r["id"], 0), "open": r["id"] in plan.get("open_roles", []),
                  "docker": r["id"] in DOCKER_ROLES}
                 for r in ROLES if not r.get("auto") and not (r.get("test_only") and not opts.get("test_mode"))]
        n_fwd = plan["roles"].get("log-pipeline", 0)
        return {"roles": roles, "groups": EXPORT_GROUPS, "categories": [{"id": g, "title": t} for g, t in GROUPS],
                "sources": [{"id": k, "title": v["title"], "role": v["role"]} for k, v in SOURCES.items()],
                "forwarders": [ROLE_BY_ID["log-pipeline"]["name"].format(n=i) for i in range(1, n_fwd + 1)]}

    @app.get("/ui/api/export/script", dependencies=[Depends(require_admin)])
    def ui_export_script(mode: str = "combined", roles: str = "", group: str = "", harden: str = "yes",
                         level: int = 1, deploy_mode: str = "auto", ship_logs: str = "yes",
                         forwarder: str = "auto", versions: str = "pinned", sources: str = "", firewall: str = "no",
                         admin_cidr: str = "") -> Response:
        data, filename, media = export_scripts(mode, roles, group, harden, level, deploy_mode, ship_logs, forwarder,
                                               versions, sources, firewall, admin_cidr)
        db.event("info", f"Admin exported script: {filename}")
        return Response(data, media_type=media,
                        headers={"Content-Disposition": f'attachment; filename="{filename}"'})

    def export_scripts(mode: str, roles: str, group: str, harden: str, level: int,
                       deploy_mode: str, ship_logs: str = "yes", forwarder: str = "auto",
                       versions: str = "pinned", sources: str = "", firewall: str = "no",
                       admin_cidr: str = "") -> tuple[bytes, str, str]:
        if firewall not in ("ask", "yes", "no"):
            raise HTTPException(400, "firewall must be ask, yes or no")
        if admin_cidr:
            import ipaddress
            try:
                ipaddress.ip_network(admin_cidr, strict=False)
            except ValueError:
                raise HTTPException(400, "admin_cidr must be a network such as 10.10.0.0/24")
        if versions not in ("pinned", "latest"):
            raise HTTPException(400, "versions must be pinned or latest")
        src = [x for x in sources.split(",") if x]
        bad = [x for x in src if x not in SOURCES]
        if bad:
            raise HTTPException(400, f"Unknown log sources: {', '.join(bad)}")
        n_fwd = plan["roles"].get("log-pipeline", 0)
        fwd_names = [ROLE_BY_ID["log-pipeline"]["name"].format(n=i) for i in range(1, n_fwd + 1)]
        if ship_logs not in ("ask", "yes", "no") or (forwarder not in ("auto", "direct") and forwarder not in fwd_names):
            raise HTTPException(400, f"ship_logs must be ask/yes/no; forwarder must be auto, direct or one of {fwd_names}")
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
                      .replace("__EXPORT_FIREWALL__", firewall)
                      .replace("__EXPORT_ADMIN_CIDR__", admin_cidr)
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

    # ------------------------------------------------------- topology map
    @app.get("/ui/api/topology", dependencies=[Depends(require_viewer)])
    def ui_topology() -> dict:
        return topology.build(app)

    @app.get("/ui/api/topology.svg", dependencies=[Depends(require_viewer)])
    def ui_topology_svg() -> Response:
        return Response(topology.svg(topology.build(app)), media_type="image/svg+xml",
                        headers={"Content-Disposition": f'inline; filename="{plan.get("cluster_name", "siem")}-topology.svg"',
                                 "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})

    # ------------------------------------------------------- decommission the bootstrap server
    def ca_key_pem() -> Optional[bytes]:
        if ca_key is None:
            return None
        return ca_key

    @app.get("/ui/api/decommission", dependencies=[Depends(require_admin)])
    def ui_decom_checks() -> dict:
        items = handover.checks(app)
        t = handover.bao_target(app)
        return {"checks": items, "ready": all(c["ok"] for c in items if c["required"]),
                "openbao": {"addr": t["addr"], "mount": t["mount"], "own": t["own"]} if t else None,
                "cluster_name": plan.get("cluster_name")}

    @app.post("/ui/api/decommission/package", dependencies=[Depends(require_admin)])
    def ui_decom_package(body: dict, request: Request) -> Response:
        pw = str(body.get("passphrase", ""))
        if len(pw) < 16:
            raise HTTPException(400, "The package passphrase must be at least 16 characters")
        if db.key is None:
            raise HTTPException(503, "The vault is locked")
        data = handover.build_package(app, data_dir, ca_key_pem(), pw)
        del pw
        db.meta_set("handover_exported_at", time.time())
        db.event("ok", f"Handover package downloaded by admin ({client_ip(request)}), {len(data)} bytes")
        name = f"siem-handover-{plan.get('cluster_name', 'siem')}-{time.strftime('%Y%m%d-%H%M%S')}.tar.gz.enc"
        return Response(data, media_type="application/octet-stream",
                        headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})

    @app.post("/ui/api/decommission/openbao", dependencies=[Depends(require_admin)])
    def ui_decom_openbao(body: dict, request: Request) -> dict:
        if body.get("confirm") is not True:
            raise HTTPException(428, "Confirm the copy to OpenBao first")
        if db.key is None:
            raise HTTPException(503, "The vault is locked")
        try:
            res = handover.to_openbao(app, ca_key_pem())
        except Exception as e:
            raise HTTPException(502, str(e))
        db.meta_set("handover_openbao", {**res, "at": time.time()})
        db.event("ok", f"Secrets and CA key copied to OpenBao {res['addr']} ({res['items']} items under {res['path']}) "
                       f"by admin ({client_ip(request)})")
        return res

    @app.post("/ui/api/decommission/wipe", dependencies=[Depends(require_admin)])
    def ui_decom_wipe(body: dict, request: Request) -> dict:
        if body.get("cluster_name") != plan.get("cluster_name") or body.get("confirm") is not True:
            raise HTTPException(428, "Type the cluster name and confirm to wipe the bootstrap server")
        items = handover.checks(app)
        bad = [c["label"] for c in items if c["required"] and not c["ok"]]
        if bad and body.get("force") is not True:
            raise HTTPException(409, "Not ready: " + "; ".join(bad))
        db.event("warn", f"Bootstrap server wiped by admin ({client_ip(request)})" + (" (forced)" if bad else ""))

        def wipe_later() -> None:
            time.sleep(1.5)
            for p in sorted(data_dir.rglob("*"), reverse=True):
                try:
                    if p.is_file() or p.is_symlink():
                        size = p.stat().st_size
                        with open(p, "r+b") as f:
                            f.write(os.urandom(min(size, 64 * 1024 * 1024)))
                        p.unlink()
                    elif p.is_dir():
                        p.rmdir()
                except OSError:
                    pass
            os._exit(0)
        if background:
            threading.Thread(target=wipe_later, daemon=True).start()
        return {"ok": True, "next": "The data is being overwritten and the server stops. Remove the container, the "
                                    "image and the volume: sudo ./install-bootstrap.sh --uninstall"}

    # ------------------------------------------------------- remote install over SSH
    def mint_remote_token(label: str) -> str:
        tok = pki.gen_token(32)
        remote_tokens[pki.fast_hash(tok)] = time.time() + 3 * 3600
        return tok

    def revoke_remote_token(tok: str) -> None:
        remote_tokens.pop(pki.fast_hash(tok), None)

    def remote_script(o: dict) -> bytes:
        data, _name, _media = export_scripts("combined" if len(o["roles"]) > 1 else "single", ",".join(o["roles"]), "",
                                             o.get("harden", "yes"), int(o.get("cis_level", 1)),
                                             o.get("deploy_mode", "auto"), o.get("ship_logs", "yes"),
                                             o.get("forwarder", "auto"), o.get("versions", "pinned"),
                                             o.get("sources", ""), o.get("firewall", "no"), o.get("admin_cidr", ""))
        return data

    jobs = remote.Jobs(lambda lvl, msg: db.event(lvl, msg), remote_script, mint_remote_token, revoke_remote_token)
    app.state.remote_jobs = jobs

    def host_ok(h: str) -> bool:
        try:
            socket.inet_aton(h)
            return True
        except OSError:
            return bool(re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", h))

    @app.post("/ui/api/remote/scan", dependencies=[Depends(require_admin)])
    def ui_remote_scan(body: dict) -> dict:
        host, port = str(body.get("host", "")).strip(), int(body.get("port") or 22)
        if not host_ok(host) or not 0 < port < 65536:
            raise HTTPException(400, "Give a valid IP or host name and port")
        try:
            k = remote.scan_host_key(host, port)
        except Exception as e:
            raise HTTPException(502, f"Cannot read the SSH host key of {host}:{port}: {e}")
        known = db.meta_get(f"known_hosts/{host}:{port}")
        k["trusted"] = bool(known and known["fingerprint"] == k["fingerprint"])
        k["changed"] = bool(known and known["fingerprint"] != k["fingerprint"])
        if k["changed"]:
            db.event("warn", f"SSH host key of {host}:{port} changed: was {known['fingerprint']}, now {k['fingerprint']}")
        return k

    @app.post("/ui/api/remote/trust", dependencies=[Depends(require_admin)])
    def ui_remote_trust(body: dict, request: Request) -> dict:
        host, port, fp = str(body.get("host", "")).strip(), int(body.get("port") or 22), str(body.get("fingerprint", ""))
        if not host_ok(host) or not fp.startswith("SHA256:"):
            raise HTTPException(400, "host, port and fingerprint are required")
        db.meta_set(f"known_hosts/{host}:{port}", {"fingerprint": fp, "type": body.get("type", ""), "at": time.time()})
        db.event("info", f"Admin ({client_ip(request)}) trusted the SSH host key {fp} of {host}:{port}")
        return {"ok": True}

    def check_targets(targets: list) -> list[dict]:
        if not isinstance(targets, list) or not targets or len(targets) > 200:
            raise HTTPException(400, "Give between 1 and 200 machines")
        seen, out = set(), []
        for t in targets:
            host, port = str(t.get("host", "")).strip(), int(t.get("port") or 22)
            user = str(t.get("user", "")).strip()
            if not host_ok(host) or not 0 < port < 65536 or not re.fullmatch(r"[a-z_][a-z0-9_.-]{0,31}", user):
                raise HTTPException(400, f"Invalid host, port or user for {host or '?'}")
            if (host, port) in seen:
                raise HTTPException(400, f"{host}:{port} appears twice")
            seen.add((host, port))
            known = db.meta_get(f"known_hosts/{host}:{port}")
            if not known:
                raise HTTPException(409, f"Confirm the SSH host key of {host}:{port} first")
            roles = [r for r in t.get("roles", []) if isinstance(r, str)]
            if not roles:
                raise HTTPException(400, f"Pick at least one role for {host}")
            for r in roles:
                if r not in ROLE_BY_ID or ROLE_BY_ID[r].get("auto") or ROLE_BY_ID[r].get("test_only") and not opts.get("test_mode"):
                    raise HTTPException(400, f"Invalid role {r} for {host}")
                if not plan["roles"].get(r) and r not in plan.get("open_roles", []):
                    raise HTTPException(409, f"Role {r} is not in the applied plan")
            c = port_conflicts(roles)
            if c:
                raise HTTPException(409, f"{host}: {c}")
            if not (t.get("password") or t.get("private_key")):
                raise HTTPException(400, f"{host}: give a password or a private key")
            out.append({"host": host, "port": port, "user": user, "roles": roles, "fingerprint": known["fingerprint"],
                        "password": t.get("password") or None, "private_key": t.get("private_key") or None,
                        "passphrase": t.get("passphrase") or None, "sudo_password": t.get("sudo_password") or None})
        return out

    def check_options(o: dict) -> dict:
        o = dict(o or {})
        o.setdefault("harden", "yes")
        if o["harden"] not in ("yes", "no"):
            raise HTTPException(400, "harden must be yes or no for a remote install")
        o.setdefault("firewall", "no")
        if o["firewall"] not in ("yes", "no"):
            raise HTTPException(400, "firewall must be yes or no for a remote install")
        if o["firewall"] == "yes" and not o.get("admin_cidr"):
            raise HTTPException(400, "Give the admin network (CIDR) allowed through the firewall")
        return {k: o[k] for k in ("harden", "cis_level", "deploy_mode", "ship_logs", "forwarder", "versions", "sources",
                                  "firewall", "admin_cidr") if k in o}

    @app.post("/ui/api/remote/jobs", dependencies=[Depends(require_admin)])
    def ui_remote_start(body: dict, request: Request) -> dict:
        if remote.paramiko is None:
            raise HTTPException(501, "Remote install needs paramiko on the bootstrap server")
        if body.get("confirm") is not True:
            raise HTTPException(428, "Confirm the install first")
        d = db.meta_get("design")
        if d and not d.get("applied_at"):
            raise HTTPException(409, "Apply the plan in the setup wizard first")
        targets = check_targets(body.get("targets"))
        options = check_options(body.get("options"))
        conc = max(1, min(int(body.get("concurrency") or len(targets)), 20))
        if conc < len(targets):
            db.event("warn", "Remote install: fewer parallel installs than machines; machines that wait for others "
                             "(for example modules waiting for Wazuh) can hold a slot until their dependencies are ready")
        job_id = jobs.start(targets, options, conc, f"admin ({client_ip(request)})",
                            lambda roles: min(PHASES.get(r, 9) for r in roles))
        del targets
        return {"id": job_id}

    @app.get("/ui/api/remote/jobs", dependencies=[Depends(require_admin)])
    def ui_remote_list() -> dict:
        return {"jobs": jobs.list()}

    @app.get("/ui/api/remote/jobs/{job_id}", dependencies=[Depends(require_admin)])
    def ui_remote_job(job_id: str, since: str = "") -> dict:
        try:
            pos = json.loads(since) if since else {}
            return jobs.view(job_id, pos if isinstance(pos, dict) else {})
        except KeyError:
            raise HTTPException(404, "No such job")
        except ValueError:
            raise HTTPException(400, "since must be a JSON object")

    @app.post("/ui/api/remote/jobs/{job_id}/resume", dependencies=[Depends(require_admin)])
    def ui_remote_resume(job_id: str, body: dict, request: Request) -> dict:
        """Run the failed machines of a job again (credentials are asked again: they were not kept)."""
        if body.get("confirm") is not True:
            raise HTTPException(428, "Confirm the re-run first")
        j = jobs.jobs.get(job_id)
        if not j:
            raise HTTPException(404, "No such job")
        creds = {c.get("key"): c for c in body.get("targets", [])}
        again = []
        for t in j["targets"]:
            if t["state"] != "failed":
                continue
            c = creds.get(t["key"])
            if not c:
                raise HTTPException(400, f"Give the credentials again for {t['key']}")
            again.append({"host": t["host"], "port": t["port"], "user": c.get("user") or t["user"], "roles": t["roles"],
                          **{k: c.get(k) for k in ("password", "private_key", "passphrase", "sudo_password")}})
        if not again:
            raise HTTPException(409, "No failed machine to resume")
        targets = check_targets(again)
        new_id = jobs.start(targets, check_options(body.get("options")), max(1, min(len(targets), 20)),
                            f"admin ({client_ip(request)})", lambda roles: min(PHASES.get(r, 9) for r in roles),
                            kind="re-run")
        return {"id": new_id}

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
