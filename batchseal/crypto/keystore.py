"""Passphrase-encrypted keystores (Scrypt + AES-256-GCM) and two-device .proposal.json helpers."""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from batchseal.crypto.primitives import canonical_json, public_key_b64, sha256_hex, sign_payload, verify_signature
from batchseal.storage import atomic_json, exclusive_lock, read_json


def _derive_key(passphrase: str, salt: bytes, n: int = 2**14, r: int = 8, p: int = 1) -> bytes:
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(passphrase.encode("utf-8"))


def save_encrypted_key(
    path: Path,
    role: str,
    priv: Ed25519PrivateKey,
    passphrase: str,
    org_hmac_key: Optional[bytes] = None,
) -> dict:
    salt = os.urandom(16)
    nonce = os.urandom(12)
    aes_key = _derive_key(passphrase, salt)
    raw_priv = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    secret_payload: Dict[str, Any] = {"ed25519_priv_b64": base64.b64encode(raw_priv).decode("ascii")}
    if org_hmac_key is not None:
        secret_payload["org_hmac_key_b64"] = base64.b64encode(org_hmac_key).decode("ascii")
    ct = AESGCM(aes_key).encrypt(nonce, json.dumps(secret_payload).encode("utf-8"), role.encode("utf-8"))
    doc = {
        "keystore_schema": "batchseal.keystore.v1",
        "role": role,
        "pubkey_b64": public_key_b64(priv),
        "kdf": {"algo": "scrypt", "n": 2**14, "r": 8, "p": 1, "salt_b64": base64.b64encode(salt).decode("ascii")},
        "cipher": {"algo": "AES-256-GCM", "nonce_b64": base64.b64encode(nonce).decode("ascii")},
        "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
    }
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with exclusive_lock(path):
        if path.exists() or path.is_symlink():
            raise FileExistsError("KEYSTORE_ALREADY_EXISTS")
        atomic_json(path, doc)
    return doc


def load_encrypted_key(path: Path, passphrase: str) -> Tuple[Ed25519PrivateKey, str, Optional[bytes]]:
    doc = read_json(path, 16384)
    role = doc["role"]
    if role not in ("MAKER", "APPROVER", "ADMIN_RECOVERY"):
        raise ValueError("INVALID_KEY_ROLE")
    kdf_cfg = doc["kdf"]
    if doc.get("keystore_schema") != "batchseal.keystore.v1" or kdf_cfg.get("algo") != "scrypt" or (kdf_cfg.get("n"), kdf_cfg.get("r"), kdf_cfg.get("p")) != (2**14, 8, 1) or doc["cipher"].get("algo") != "AES-256-GCM":
        raise ValueError("UNSUPPORTED_KEYSTORE_PARAMETERS")
    salt = base64.b64decode(kdf_cfg["salt_b64"], validate=True)
    nonce = base64.b64decode(doc["cipher"]["nonce_b64"])
    ct = base64.b64decode(doc["ciphertext_b64"])
    if len(salt) != 16 or len(nonce) != 12 or len(ct) > 4096:
        raise ValueError("INVALID_KEYSTORE_LENGTHS")
    aes_key = _derive_key(passphrase, salt, n=kdf_cfg["n"], r=kdf_cfg["r"], p=kdf_cfg["p"])
    pt = AESGCM(aes_key).decrypt(nonce, ct, role.encode("utf-8"))
    secret = json.loads(pt.decode("utf-8"))
    priv = Ed25519PrivateKey.from_private_bytes(base64.b64decode(secret["ed25519_priv_b64"]))
    pub = public_key_b64(priv)
    if pub != doc["pubkey_b64"]:
        raise ValueError("KEYSTORE_INTEGRITY_ERROR: Derived public key mismatch.")
    hmac_key = base64.b64decode(secret["org_hmac_key_b64"]) if "org_hmac_key_b64" in secret else None
    return priv, pub, hmac_key


def create_proposal(maker_priv: Ed25519PrivateKey, event_body: dict) -> dict:
    event_hash = sha256_hex(canonical_json(event_body))
    return {
        "proposal_schema": "batchseal.proposal.v1",
        "body": event_body,
        "event_hash": event_hash,
        "maker_pubkey": public_key_b64(maker_priv),
        "maker_sig": sign_payload(maker_priv, {"event_hash": event_hash, "role": "MAKER"}),
    }


def verify_proposal(proposal: dict, expected_maker_pub: str) -> Tuple[bool, str]:
    if proposal.get("proposal_schema") != "batchseal.proposal.v1":
        return False, "INVALID_PROPOSAL_SCHEMA"
    if proposal.get("maker_pubkey") != expected_maker_pub:
        return False, "PROPOSAL_MAKER_PUBKEY_MISMATCH"
    recomputed = sha256_hex(canonical_json(proposal.get("body", {})))
    if recomputed != proposal.get("event_hash"):
        return False, "PROPOSAL_BODY_HASH_MISMATCH"
    if not verify_signature(expected_maker_pub, {"event_hash": recomputed, "role": "MAKER"}, proposal.get("maker_sig", "")):
        return False, "PROPOSAL_MAKER_SIGNATURE_INVALID"
    return True, "OK"
