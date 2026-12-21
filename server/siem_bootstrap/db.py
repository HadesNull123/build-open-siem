"""Lưu trạng thái cài đặt trong SQLite."""
from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Optional

from . import vault

_KV_SECRET = re.compile(r"(?i)([\w.-]*(?:password|passwd|secret|token|api[_-]?key|private[_-]?key))(\s*[=:]\s*)(['\"]?)[^\s'\",;]+")

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS nodes (
  id TEXT PRIMARY KEY,
  hostname TEXT NOT NULL,
  ip TEXT NOT NULL,
  fqdn TEXT,
  os TEXT,
  token_hash TEXT NOT NULL,
  registered_at REAL NOT NULL,
  last_seen REAL NOT NULL,
  finalized_at REAL,
  UNIQUE(hostname, ip)
);
CREATE TABLE IF NOT EXISTS node_roles (
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  role TEXT NOT NULL,
  ordinal INTEGER NOT NULL,
  name TEXT NOT NULL,
  requested INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'registered',
  step TEXT,
  progress INTEGER NOT NULL DEFAULT 0,
  updated_at REAL NOT NULL,
  PRIMARY KEY (node_id, role),
  UNIQUE (role, ordinal)
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,
  node_id TEXT,
  role TEXT,
  step TEXT,
  level TEXT NOT NULL,
  message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_node ON events(node_id, id);
CREATE TABLE IF NOT EXISTS health (
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  role TEXT NOT NULL,
  name TEXT NOT NULL,
  ok INTEGER NOT NULL,
  detail TEXT,
  ts REAL NOT NULL,
  PRIMARY KEY (node_id, role, name)
);
CREATE TABLE IF NOT EXISTS port_checks (
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  port INTEGER NOT NULL,
  ok INTEGER NOT NULL,
  detail TEXT,
  ts REAL NOT NULL,
  PRIMARY KEY (node_id, port)
);
CREATE TABLE IF NOT EXISTS integrations (
  name TEXT PRIMARY KEY,
  source TEXT,
  target TEXT,
  status TEXT NOT NULL,
  detail TEXT,
  node_id TEXT,
  ts REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS kv (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  node_id TEXT,
  updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS secrets (
  name TEXT PRIMARY KEY,
  value BLOB NOT NULL,
  created_by TEXT,
  created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS certs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  node_id TEXT,
  common_name TEXT,
  cert_pem TEXT NOT NULL,
  issued_at REAL NOT NULL
);
"""


class DB:
    """SQLite store. Secret values are AES-256-GCM encrypted with the vault key (never stored);
    events are redacted so that no known secret value is ever written in clear text."""

    def __init__(self, path: Path, key: Optional[bytes] = None):
        self.path = Path(path)
        self.key = key
        self.redact_values: set[str] = set()
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False, timeout=30)
        self.conn.row_factory = sqlite3.Row
        with self.lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA foreign_keys=ON")
            self.conn.executescript(SCHEMA)
            self.conn.commit()

    # --- tiện ích ---
    def q(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self.lock:
            return self.conn.execute(sql, args).fetchall()

    def one(self, sql: str, args: tuple = ()) -> Optional[sqlite3.Row]:
        with self.lock:
            return self.conn.execute(sql, args).fetchone()

    def x(self, sql: str, args: tuple = ()) -> int:
        with self.lock:
            cur = self.conn.execute(sql, args)
            self.conn.commit()
            return cur.lastrowid

    # --- meta ---
    def meta_get(self, key: str, default: Any = None) -> Any:
        r = self.one("SELECT value FROM meta WHERE key=?", (key,))
        return json.loads(r["value"]) if r else default

    def meta_set(self, key: str, value: Any) -> None:
        self.x("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
               (key, json.dumps(value)))

    def meta_del(self, key: str) -> None:
        self.x("DELETE FROM meta WHERE key=?", (key,))

    # --- events ---
    def redact(self, message: str) -> str:
        for v in sorted(self.redact_values, key=len, reverse=True):
            if v and v in message:
                message = message.replace(v, "***")
        return _KV_SECRET.sub(lambda m: m.group(1) + m.group(2) + m.group(3) + "***", message)

    def event(self, level: str, message: str, node_id: Optional[str] = None,
              role: Optional[str] = None, step: Optional[str] = None) -> int:
        return self.x("INSERT INTO events(ts,node_id,role,step,level,message) VALUES(?,?,?,?,?,?)",
                      (time.time(), node_id, role, step, level, self.redact(message)[:20000]))

    # --- secrets (encrypted at rest) ---
    def _need_key(self) -> bytes:
        if not self.key:
            raise PermissionError("vault locked: start the server with the vault passphrase")
        return self.key

    def _remember(self, value: bytes) -> None:
        try:
            text = value.decode()
        except UnicodeDecodeError:
            return
        for line in text.splitlines() or [text]:
            line = line.strip()
            if 8 <= len(line) <= 512 and "\n" not in line:
                self.redact_values.add(line)

    def secret_exists(self, name: str) -> bool:
        return self.one("SELECT 1 FROM secrets WHERE name=?", (name,)) is not None

    def secret_get(self, name: str) -> Optional[bytes]:
        r = self.one("SELECT value FROM secrets WHERE name=?", (name,))
        if not r:
            return None
        return vault.decrypt(self._need_key(), bytes(r["value"]), name.encode())

    def secret_put(self, name: str, value: bytes, created_by: str, overwrite: bool = True) -> bool:
        key = self._need_key()
        with self.lock:
            if not overwrite and self.secret_exists(name):
                return False
            blob = vault.encrypt(key, value, name.encode())
            self.x("INSERT INTO secrets(name,value,created_by,created_at) VALUES(?,?,?,?) "
                   "ON CONFLICT(name) DO UPDATE SET value=excluded.value, created_by=excluded.created_by, "
                   "created_at=excluded.created_at", (name, blob, created_by, time.time()))
            self._remember(value)
            return True

    def load_redactions(self) -> None:
        for r in self.q("SELECT name FROM secrets"):
            self._remember(self.secret_get(r["name"]) or b"")
