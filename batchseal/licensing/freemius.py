"""Decoupled Freemius MoR licensing with 14-day no-card local trial and signed 30-day offline grace tokens.

Zero payment file bytes, account numbers, or vendor names are ever transmitted during license checks.
"""
from __future__ import annotations

import datetime
import json
from pathlib import Path
from typing import Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from batchseal.crypto.primitives import sign_payload, verify_signature


def start_local_trial(state_path: Path, days: int = 14, now_utc: Optional[datetime.datetime] = None) -> dict:
    """Start a 14-day, no-card, 100% offline local Pro trial."""
    now = now_utc or datetime.datetime.now(datetime.timezone.utc)
    expires = now + datetime.timedelta(days=days)
    doc = {
        "license_schema": "batchseal.license.v1",
        "mode": "LOCAL_TRIAL",
        "tier": "PRO",
        "started_at_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at_utc": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "max_devices": 3,
    }
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return doc


def issue_offline_grace_token(
    *, vendor_signing_priv: Ed25519PrivateKey, license_id: str, tier: str,
    max_devices: int, valid_days: int = 30, issued_at: Optional[datetime.datetime] = None,
) -> dict:
    """Issue a locally verifiable Ed25519 offline grace token so Pro continues working air-gapped."""
    now = issued_at or datetime.datetime.now(datetime.timezone.utc)
    payload = {
        "license_schema": "batchseal.license.v1",
        "mode": "FREEMIUS_OFFLINE_GRACE",
        "license_id": license_id,
        "tier": tier,
        "max_devices": max_devices,
        "issued_at_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "grace_until_utc": (now + datetime.timedelta(days=valid_days)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    return {"license": payload, "signature_ed25519": sign_payload(vendor_signing_priv, payload)}


def check_local_entitlement(
    state_path: Path,
    vendor_pubkey_b64: Optional[str] = None,
    now_utc: Optional[datetime.datetime] = None,
) -> Tuple[bool, str, str]:
    """Return (is_pro_active, tier, reason) with zero network calls."""
    if not state_path.exists():
        return False, "CORE_FREE", "NO_LICENSE_OR_TRIAL_FOUND"
    now = now_utc or datetime.datetime.now(datetime.timezone.utc)
    doc = json.loads(state_path.read_text(encoding="utf-8"))

    if doc.get("mode") == "LOCAL_TRIAL":
        exp = datetime.datetime.strptime(doc["expires_at_utc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
        if now <= exp:
            return True, doc.get("tier", "PRO"), "LOCAL_TRIAL_ACTIVE"
        return False, "CORE_FREE", "LOCAL_TRIAL_EXPIRED"

    if "license" in doc and "signature_ed25519" in doc:
        lic = doc["license"]
        if not vendor_pubkey_b64 or not verify_signature(vendor_pubkey_b64, lic, doc["signature_ed25519"]):
            return False, "CORE_FREE", "INVALID_OFFLINE_GRACE_SIGNATURE"
        exp = datetime.datetime.strptime(lic["grace_until_utc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
        if now <= exp:
            return True, lic.get("tier", "PRO"), "FREEMIUS_OFFLINE_GRACE_VALID"
        return False, "CORE_FREE", "OFFLINE_GRACE_EXPIRED_RENEW_REQUIRED"

    return False, "CORE_FREE", "UNRECOGNIZED_LICENSE_STATE"
