"""Vendor-signed, device-bound entitlements; never consulted by payment decisions."""
from datetime import datetime, timezone, timedelta
import re
import secrets
from pathlib import Path
from batchseal.crypto.primitives import sign_payload, verify_signature
from batchseal.storage import atomic_json, exclusive_lock, read_json

TIERS = {"CORE": frozenset({"inspect", "verify"}),
         "PRO": frozenset({"inspect", "verify", "desktop", "signed_evidence"}),
         "PRACTICE": frozenset({"inspect", "verify", "desktop", "signed_evidence", "clients"})}


def license_status(root: Path, vendor_pubkey=None, at=None):
    """Keep safety checks available when local commercial state cannot be read or saved.

    Activation and revocation still fail on corrupt/locked state. Never reset that state
    here: doing so could discard serial, revocation or clock-rollback protections.
    """
    try:
        return LicenseStore(root, vendor_pubkey).status(at)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
        return {"tier": "CORE", "features": sorted(TIERS["CORE"]),
                "reason": "LICENSE_STATE_UNAVAILABLE_REVIEW_REQUIRED", "device_id": None,
                "live_checkout": False}


def timestamp(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("TIMEZONE_REQUIRED")
    return parsed.astimezone(timezone.utc)


def issue_license(private_key, *, license_id, device_id, tier, serial, issued_at,
                  expires_at, grace_until, refresh_after):
    payload = {"schema": "batchseal.entitlement.v2", "license_id": license_id, "device_id": device_id,
               "tier": tier, "serial": serial, "issued_at": issued_at, "expires_at": expires_at,
               "grace_until": grace_until, "refresh_after": refresh_after}
    _validate(payload)
    return {"license": payload, "signature": sign_payload(private_key, payload)}


def _validate(lic):
    if lic.get("schema") != "batchseal.entitlement.v2" or lic.get("tier") not in ("PRO", "PRACTICE"):
        raise ValueError("INVALID_LICENSE_SCHEMA_OR_TIER")
    if not isinstance(lic.get("license_id"), str) or not 1 <= len(lic["license_id"]) <= 128:
        raise ValueError("INVALID_LICENSE_ID")
    if not re.fullmatch(r"[a-f0-9]{32}", lic["device_id"]) or type(lic["serial"]) is not int or lic["serial"] < 1:
        raise ValueError("INVALID_DEVICE_OR_SERIAL")
    issued, expiry, grace, refresh = (timestamp(lic[k]) for k in ("issued_at", "expires_at", "grace_until", "refresh_after"))
    if not issued < expiry <= grace <= expiry + timedelta(days=30) or not issued < refresh <= issued + timedelta(days=30):
        raise ValueError("INVALID_LICENSE_VALIDITY_WINDOW")


class LicenseStore:
    def __init__(self, root: Path, vendor_pubkey=None):
        self.root = root
        if root.is_symlink():
            raise ValueError("SYMLINK_LICENSE_DIRECTORY")
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path = root / "activation.json"
        self.vendor = vendor_pubkey

    def _load(self):
        if self.path.exists():
            state = read_json(self.path, 65536)
            if (not isinstance(state, dict)
                    or not isinstance(state.get("device_id"), str)
                    or not re.fullmatch(r"[a-f0-9]{32}", state["device_id"])
                    or any(type(state.get(key)) is not int or state[key] < 0
                           for key in ("highest_serial", "revocation_sequence"))
                    or not isinstance(state.get("revoked_ids"), list)
                    or not all(isinstance(item, str) for item in state["revoked_ids"])
                    or "license" not in state or (state["license"] is not None and not isinstance(state["license"], dict))
                    or "last_seen" not in state
                    or (state["last_seen"] is not None and not isinstance(state["last_seen"], str))):
                raise ValueError("INVALID_LOCAL_LICENSE_STATE")
            if state["last_seen"] is not None:
                timestamp(state["last_seen"])
            return state
        return {"device_id": secrets.token_hex(16), "highest_serial": 0, "revocation_sequence": 0,
                "revoked_ids": [], "last_seen": None, "license": None}

    def _evaluate(self, state, current):
        result = {"tier": "CORE", "features": sorted(TIERS["CORE"]), "reason": "NO_SIGNED_LICENSE",
                  "device_id": state["device_id"], "live_checkout": False}
        if state.get("last_seen") and current < timestamp(state["last_seen"]):
            result["reason"] = "CLOCK_ROLLBACK_REVIEW_REQUIRED"
            return result
        doc = state.get("license")
        if not doc:
            return result
        try:
            lic = doc["license"]
            _validate(lic)
            if not self.vendor or not verify_signature(self.vendor, lic, doc["signature"]):
                raise ValueError("INVALID_VENDOR_SIGNATURE")
            if lic["device_id"] != state["device_id"] or lic["serial"] != state["highest_serial"]:
                raise ValueError("DEVICE_OR_SERIAL_MISMATCH")
            if lic["license_id"] in state["revoked_ids"]:
                raise ValueError("LICENSE_REVOKED")
            if current < timestamp(lic["issued_at"]):
                raise ValueError("LICENSE_NOT_YET_VALID")
            if current >= min(timestamp(lic["grace_until"]), timestamp(lic["refresh_after"])):
                raise ValueError("OFFLINE_WINDOW_EXPIRED_RENEW_REQUIRED")
            result.update(tier=lic["tier"], features=sorted(TIERS[lic["tier"]]),
                          reason="GRACE_PERIOD" if current >= timestamp(lic["expires_at"]) else "ACTIVE")
        except (ValueError, TypeError, KeyError):
            result["reason"] = "LICENSE_INVALID_EXPIRED_OR_REVOKED"
        return result

    def status(self, at=None):
        current = at or datetime.now(timezone.utc)
        with exclusive_lock(self.path):
            state = self._load()
            result = self._evaluate(state, current)
            if not state.get("last_seen") or current >= timestamp(state["last_seen"]):
                state["last_seen"] = current.isoformat()
            atomic_json(self.path, state)
            return result

    def activate(self, document, at=None):
        current = at or datetime.now(timezone.utc)
        with exclusive_lock(self.path):
            state = self._load()
            lic = document["license"]
            _validate(lic)
            if not self.vendor or not verify_signature(self.vendor, lic, document["signature"]):
                raise ValueError("INVALID_VENDOR_SIGNATURE")
            if lic["device_id"] != state["device_id"]:
                raise ValueError("LICENSE_DEVICE_MISMATCH")
            if lic["serial"] <= state["highest_serial"]:
                raise ValueError("LICENSE_REPLAY_OR_ROLLBACK")
            state["license"] = document
            state["highest_serial"] = lic["serial"]
            result = self._evaluate(state, current)
            if result["tier"] == "CORE":
                raise ValueError(result["reason"])
            state["last_seen"] = current.isoformat()
            atomic_json(self.path, state)
            return result

    def revoke(self, document, at=None):
        current = at or datetime.now(timezone.utc)
        payload = document["revocations"]
        if not self.vendor or not verify_signature(self.vendor, payload, document["signature"]):
            raise ValueError("INVALID_REVOCATION_SIGNATURE")
        if payload.get("schema") != "batchseal.revocations.v1" or not isinstance(payload.get("license_ids"), list) or len(payload["license_ids"]) > 1000 or not all(isinstance(x, str) for x in payload["license_ids"]):
            raise ValueError("INVALID_REVOCATIONS")
        if timestamp(payload["issued_at"]) > current:
            raise ValueError("FUTURE_REVOCATION")
        with exclusive_lock(self.path):
            state = self._load()
            if type(payload["sequence"]) is not int or payload["sequence"] <= state["revocation_sequence"]:
                raise ValueError("REVOCATION_REPLAY")
            state["revocation_sequence"] = payload["sequence"]
            state["revoked_ids"] = sorted(set(state["revoked_ids"]) | set(payload["license_ids"]))
            atomic_json(self.path, state)
        return self.status(current)
