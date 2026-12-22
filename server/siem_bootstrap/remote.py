"""Remote install over SSH from the bootstrap server.

Credentials (password, private key, key passphrase, sudo password) live only in the job object in memory and
are dropped as soon as their target finishes; they never reach the database, the event log, process arguments
or the report. Host keys are trusted on first use only after the admin confirmed the fingerprint.
On the target, the installer and a one-time install password are uploaded over SFTP into a private temporary
directory (0700), run with sudo, and deleted afterwards; nothing that lets the bootstrap server back in is left.
"""
from __future__ import annotations

import base64
import hashlib
import io
import re
import shlex
import socket
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Optional

try:
    import paramiko
except ImportError:   # the server still runs; remote install reports that it is unavailable
    paramiko = None

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
MAX_LINES = 3000


def fingerprint(key) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")


def scan_host_key(host: str, port: int, timeout: int = 10) -> dict:
    """Read the server's host key without authenticating."""
    if paramiko is None:
        raise RuntimeError("paramiko is not installed on the bootstrap server")
    sock = socket.create_connection((host, port), timeout=timeout)
    t = paramiko.Transport(sock)
    try:
        t.start_client(timeout=timeout)
        k = t.get_remote_server_key()
        return {"host": host, "port": port, "type": k.get_name(), "fingerprint": fingerprint(k)}
    finally:
        t.close()


def load_key(text: str, passphrase: Optional[str]):
    errors = []
    for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return cls.from_private_key(io.StringIO(text), password=passphrase or None)
        except paramiko.PasswordRequiredException:
            raise ValueError("The private key needs its passphrase")
        except (paramiko.SSHException, ValueError) as e:
            errors.append(str(e))
    raise ValueError("Unrecognised or wrong private key (Ed25519, ECDSA and RSA keys are supported)")


class PinnedHostKey(paramiko.MissingHostKeyPolicy if paramiko else object):
    def __init__(self, expected: str):
        self.expected = expected

    def missing_host_key(self, client, hostname, key):
        got = fingerprint(key)
        if got != self.expected:
            raise paramiko.SSHException(f"Host key mismatch: expected {self.expected}, got {got}. "
                                        "The machine was reinstalled or someone is in the middle: check before trusting it.")


class Jobs:
    """Remote install batches. One job = several targets, run with a concurrency limit."""

    def __init__(self, audit: Callable[[str, str], None], make_script: Callable[[dict], bytes],
                 mint_token: Callable[[str], str], revoke_token: Callable[[str], None]):
        self.audit, self.make_script, self.mint, self.revoke = audit, make_script, mint_token, revoke_token
        self.jobs: dict[str, dict] = {}
        self.lock = threading.Lock()

    # ------------------------------------------------------------------ public views
    def view(self, job_id: str, since: Optional[dict] = None) -> dict:
        j = self.jobs.get(job_id)
        if not j:
            raise KeyError(job_id)
        out = {k: j[k] for k in ("id", "created_at", "created_by", "state", "concurrency", "kind")}
        out["targets"] = []
        for t in j["targets"]:
            start = (since or {}).get(t["key"], 0)
            out["targets"].append({k: t[k] for k in ("key", "host", "port", "user", "roles", "state", "exit_code",
                                                     "attempts", "started_at", "finished_at", "error")}
                                  | {"log": t["log"][start:], "log_from": start, "log_total": len(t["log"])})
        return out

    def list(self) -> list[dict]:
        return [{"id": j["id"], "created_at": j["created_at"], "state": j["state"], "kind": j["kind"],
                 "targets": [{"host": t["host"], "roles": t["roles"], "state": t["state"]} for t in j["targets"]]}
                for j in sorted(self.jobs.values(), key=lambda x: -x["created_at"])]

    # ------------------------------------------------------------------ start
    def start(self, targets: list[dict], options: dict, concurrency: int, user: str, phase_of: Callable[[list], int],
              kind: str = "install") -> str:
        job_id = uuid.uuid4().hex[:12]
        ts = []
        for t in sorted(targets, key=lambda x: phase_of(x["roles"])):
            ts.append({"key": f"{t['host']}:{t['port']}", "host": t["host"], "port": int(t["port"]), "user": t["user"],
                       "roles": t["roles"], "fingerprint": t["fingerprint"], "state": "queued", "exit_code": None,
                       "attempts": 0, "started_at": None, "finished_at": None, "error": None, "log": [],
                       "_cred": {k: t.get(k) for k in ("password", "private_key", "passphrase", "sudo_password")},
                       "_options": options})
        job = {"id": job_id, "created_at": time.time(), "created_by": user, "state": "running",
               "concurrency": concurrency, "targets": ts, "kind": kind}
        with self.lock:
            self.jobs[job_id] = job
        self.audit("info", f"Remote {kind} job {job_id} started by {user}: " +
                   "; ".join(f"{t['user']}@{t['key']} ({','.join(t['roles'])})" for t in ts))
        threading.Thread(target=self._run, args=(job,), daemon=True).start()
        return job_id

    def _run(self, job: dict) -> None:
        with ThreadPoolExecutor(max_workers=max(1, job["concurrency"])) as pool:
            list(pool.map(self._target, [(job, t) for t in job["targets"]]))
        states = {t["state"] for t in job["targets"]}
        job["state"] = "done" if states == {"done"} else "failed"
        self.audit("info" if job["state"] == "done" else "warn",
                   f"Remote {job['kind']} job {job['id']} finished: " +
                   ", ".join(f"{t['key']} {t['state']}" for t in job["targets"]))

    def _say(self, t: dict, line: str, secrets: list[str]) -> None:
        line = ANSI.sub("", line).rstrip("\r\n")
        for s in secrets:
            if s and len(s) >= 4:
                line = line.replace(s, "[redacted]")
        t["log"].append(line)
        if len(t["log"]) > MAX_LINES:
            del t["log"][: len(t["log"]) - MAX_LINES]

    def _target(self, arg: tuple) -> None:
        job, t = arg
        cred = t.pop("_cred")
        token = None
        secrets = [v for v in cred.values() if v]
        try:
            t["state"], t["started_at"] = "running", time.time()
            for attempt in range(1, 4):
                t["attempts"] = attempt
                try:
                    token = token or self.mint(f"remote {t['key']}")
                    secrets.append(token)
                    code = self._ssh_run(t, cred, token, secrets)
                    t["exit_code"] = code
                    t["state"] = "done" if code == 0 else "failed"
                    if code != 0:
                        t["error"] = f"the installer exited with code {code}; read the log, fix, then resume"
                    break
                except (socket.timeout, ConnectionError, OSError) as e:
                    self._say(t, f"[bootstrap] connection problem (attempt {attempt}/3): {e}", secrets)
                    time.sleep(5 * attempt)
            else:
                t["state"], t["error"] = "failed", "could not connect after 3 attempts"
        except Exception as e:  # report every failure on the target, never crash the pool
            t["state"], t["error"] = "failed", str(e)
            self._say(t, f"[bootstrap] {type(e).__name__}: {e}", secrets)
        finally:
            if token:
                self.revoke(token)
            cred.clear()
            del secrets[:]
            t["finished_at"] = time.time()
            t.pop("_options", None)
            self.audit("info" if t["state"] == "done" else "warn",
                       f"Remote {job['kind']} on {t['user']}@{t['key']} ({','.join(t['roles'])}): {t['state']}"
                       + (f", exit code {t['exit_code']}" if t["exit_code"] is not None else ""))

    def _ssh_run(self, t: dict, cred: dict, token: str, secrets: list[str]) -> int:
        cli = paramiko.SSHClient()
        cli.set_missing_host_key_policy(PinnedHostKey(t["fingerprint"]))
        kw = {"hostname": t["host"], "port": t["port"], "username": t["user"], "timeout": 15, "banner_timeout": 30,
              "auth_timeout": 30, "allow_agent": False, "look_for_keys": False}
        if cred.get("private_key"):
            kw["pkey"] = load_key(cred["private_key"], cred.get("passphrase"))
        if cred.get("password"):
            kw["password"] = cred["password"]
        self._say(t, f"[bootstrap] connecting to {t['user']}@{t['host']}:{t['port']} (host key {t['fingerprint']})", secrets)
        cli.connect(**kw)
        try:
            tr = cli.get_transport()
            tr.set_keepalive(30)
            # private temporary directory on the target
            _, o, _ = cli.exec_command("umask 077; mktemp -d /tmp/siem-remote.XXXXXXXX", timeout=30)
            tmp = o.read().decode().strip()
            if not re.fullmatch(r"/tmp/siem-remote\.[A-Za-z0-9]{8}", tmp):
                raise RuntimeError("could not create a private temporary directory on the target")
            try:
                sftp = cli.open_sftp()
                with sftp.file(f"{tmp}/install.sh", "wb") as f:
                    f.write(self.make_script({"roles": t["roles"], **t.get("_options", {})}))
                with sftp.file(f"{tmp}/token", "wb") as f:
                    f.write(token.encode())
                sftp.chmod(f"{tmp}/install.sh", 0o700)
                sftp.chmod(f"{tmp}/token", 0o600)
                sftp.close()
                opts = t.get("_options", {})
                args = ["bash", f"{tmp}/install.sh", "--yes", "--role", ",".join(t["roles"]), "--no-wait"]
                if opts.get("harden") == "no":
                    args.append("--no-harden")
                else:
                    args.append("--harden")
                if opts.get("firewall") == "yes":
                    args += ["--firewall", "--admin-cidr", opts["admin_cidr"]]
                else:
                    args.append("--no-firewall")
                inner = "SIEM_INSTALL_TOKEN_FILE=" + shlex.quote(f"{tmp}/token") + " " + " ".join(shlex.quote(a) for a in args)
                if t["user"] == "root":
                    cmd = f"bash -c {shlex.quote(inner)}"
                    stdin_data = b""
                elif cred.get("sudo_password"):
                    cmd = f"sudo -S -p '' bash -c {shlex.quote(inner)}"
                    stdin_data = (cred["sudo_password"] + "\n").encode()
                else:
                    cmd = f"sudo -n bash -c {shlex.quote(inner)}"
                    stdin_data = b""
                self._say(t, f"[bootstrap] running the installer for {', '.join(t['roles'])}", secrets)
                ch = tr.open_session()
                ch.set_combine_stderr(True)
                ch.exec_command(cmd)
                if stdin_data:
                    ch.sendall(stdin_data)
                ch.shutdown_write()
                buf = b""
                while True:
                    if ch.recv_ready():
                        buf += ch.recv(65536)
                        *lines, buf = buf.split(b"\n")
                        for ln in lines:
                            self._say(t, ln.decode(errors="replace"), secrets)
                    elif ch.exit_status_ready():
                        while ch.recv_ready():
                            buf += ch.recv(65536)
                        for ln in buf.split(b"\n"):
                            if ln:
                                self._say(t, ln.decode(errors="replace"), secrets)
                        break
                    else:
                        time.sleep(0.2)
                return ch.recv_exit_status()
            finally:
                # remove the uploaded files (the token is useless now anyway: it is revoked right after)
                try:
                    _, o, _ = cli.exec_command(f"rm -rf -- {shlex.quote(tmp)}", timeout=30)
                    o.channel.recv_exit_status()
                except Exception:
                    pass
        finally:
            cli.close()
