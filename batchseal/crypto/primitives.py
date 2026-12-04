"""Cryptographic primitives: canonical JSON, SHA-256, Ed25519, and HMAC-SHA256 account blinding."""

import base64
import hashlib
import hmac
import json
import re
from typing import Any, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def canonical_json(obj: Any) -> bytes:
    """Deterministic UTF-8 canonical JSON serialization for signing and hashing."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def public_key_b64(priv: Ed25519PrivateKey) -> str:
    return base64.b64encode(
        priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    ).decode("ascii")


def generate_keypair() -> Tuple[Ed25519PrivateKey, str]:
    priv = Ed25519PrivateKey.generate()
    return priv, public_key_b64(priv)


def sign_payload(priv: Ed25519PrivateKey, payload: Any) -> str:
    return base64.b64encode(priv.sign(canonical_json(payload))).decode("ascii")


def verify_signature(pub_b64: str, payload: Any, sig_b64: str) -> bool:
    try:
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64))
        pub.verify(base64.b64decode(sig_b64), canonical_json(payload))
        return True
    except (InvalidSignature, ValueError, Exception):
        return False


def blind_account(
    org_hmac_key: bytes, rail: str, bank_id: str, account_id: str
) -> str:
    """Irreversible keyed HMAC-SHA256 fingerprint; eliminates raw account storage on disk."""
    clean_bank = re.sub(r"[^A-Z0-9:]", "", bank_id.strip().upper())
    clean_acct = re.sub(r"[^A-Z0-9]", "", account_id.strip().upper())
    canon = f"{rail.upper()}|{clean_bank}|{clean_acct}"
    return hmac.new(org_hmac_key, canon.encode("utf-8"), hashlib.sha256).hexdigest()


def mask_account(account_id: str) -> str:
    clean = re.sub(r"\s+", "", account_id.strip())
    return ("*" * len(clean)) if len(clean) <= 4 else ("*" * (len(clean) - 4) + clean[-4:])
