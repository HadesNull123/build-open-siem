"""Encryption at rest for the bootstrap server.

Every secret (generated passwords, the Wazuh certificate bundle, OpenBao unseal keys, the CA private key, the
TLS key of the bootstrap server) is encrypted with a key derived from a passphrase that only the operator holds.
The passphrase is never written to disk; it is entered when the server starts and kept in memory only.
"""
from __future__ import annotations

import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"sv1:"
CHECK = b"siem-bootstrap-vault-check"


def derive_key(passphrase: str, salt: bytes) -> bytes:
    return hashlib.scrypt(passphrase.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=32)


def new_salt() -> bytes:
    return os.urandom(16)


def encrypt(key: bytes, data: bytes, aad: bytes = b"") -> bytes:
    nonce = os.urandom(12)
    return MAGIC + nonce + AESGCM(key).encrypt(nonce, data, aad)


def decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    if not blob.startswith(MAGIC):
        raise ValueError("not an encrypted value")
    nonce, ct = blob[4:16], blob[16:]
    return AESGCM(key).decrypt(nonce, ct, aad)


def make_check(key: bytes) -> bytes:
    return encrypt(key, CHECK)


def verify(key: bytes, check_blob: bytes) -> bool:
    try:
        return decrypt(key, check_blob) == CHECK
    except Exception:
        return False
