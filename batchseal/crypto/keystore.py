"""Passphrase-encrypted keystores (Scrypt + AES-256-GCM) and two-device .proposal.json helpers."""

import base64
import json
import os
from pathlib import Path
from typing import Any, Dict, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from batchseal.crypto.primitives import public_key_b64, sha256_hex, sign_payload, verify_signature


def _derive_key(passphrase: str, salt: bytes, n: int = 2**14, r: int = 8, p: int = 1) -> bytes:
    kdf = Scrypt(salt=salt, length=32, n=n, r=r, p=p)
    return kdf.derive(passphrase.encode("utf-8"))


def save_encrypted_key(
    path: Path,
    role: str,
    priv: Ed25519PrivateKey,
    passphrase: str,
    org_hmac_key: bytes | None = None,
) -> dict:
    """Encrypt an Ed25519 private key (and optional org_hmac_key) at rest with Scrypt + AES-256-GCM."""
    salt = os.urandom(16)
    nonce = os.urandom(12)
    aes_key = _derive_key(passphrase, salt)

    raw_priv = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    secret_payload: Dict[str, Any] = {
        "ed25519_priv_b64": base64.b64encode(raw_priv).decode("ascii"),
    }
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
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return doc


def load_encrypted_key(path: Path, passphrase: str) -> Tuple[Ed25519PrivateKey, str, bytes | None]:
    """Decrypt a BatchSeal keystore file and return (private_key, pubkey_b64, optional_org_hmac_key)."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    role = doc["role"]
    kdf_cfg = doc["kdf"]
    salt = base64.b64decode(kdf_cfg["salt_b64"])
    nonce = base64.b64decode(doc["cipher"]["nonce_b64"])
    ct = base64.b64decode(doc["ciphertext_b64"])
    aes_key = _derive_key(passphrase, salt, n=kdf_cfg["n"], r=kdf_cfg["r"], p=kdf_cfg["p"])
    pt = AESGCM(aes_key).decrypt(nonce, ct, role.encode("utf-8"))
    secret = json.loads(pt.decode("utf-8"))
    priv = Ed25519PrivateKey.from_private_bytes(base64.b64decode(secret["ed25519_priv_b64"]))
    pub = public_key_b64(priv)
    if pub != doc["pubkey_b64"]:
        raise ValueError("KEYSTORE_INTEGRITY_ERROR: Derived public key does not match keystore header.")
    hmac_key = base64.b64decode(secret["org_hmac_key_b64"]) if "org_hmac_key_b64" in secret else None
    return priv, pub, hmac_key


def create_proposal(
    maker_priv: Ed25519PrivateKey,
    event_body: dict,
) -> dict:
    """Create a blinded, Maker-signed .proposal.json containing zero raw bank account numbers."""
    from batchseal.crypto.primitives import canonical_json

    event_hash = sha256_hex(canonical_json(event_body))
    return {
        "proposal_schema": "batchseal.proposal.v1",
        "body": event_body,
        "event_hash": event_hash,
        "maker_pubkey": public_key_b64(maker_priv),
        "maker_sig": sign_payload(maker_priv, {"event_hash": event_hash, "role": "MAKER"}),
    }


def verify_proposal(proposal: dict, expected_maker_pub: str) -> Tuple[bool, str]:
    """Verify a Maker-signed .proposal.json before Approver countersigning on a separate device."""
    from batchseal.crypto.primitives import canonical_json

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
