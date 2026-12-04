"""Dual-signed, SHA-256 hash-chained, zero-plaintext PayeeLockfile with ROTATE_KEY support."""

import json
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from batchseal.crypto.keystore import create_proposal, verify_proposal
from batchseal.crypto.primitives import (
    blind_account,
    canonical_json,
    mask_account,
    public_key_b64,
    sha256_hex,
    sign_payload,
    verify_signature,
)
from batchseal.parsers.checksums import name_skeleton


class PayeeLockfile:
    """Append-only, dual-signed payee integrity state machine."""

    def __init__(
        self,
        org_name: str,
        org_hmac_key: bytes,
        maker_pub: str,
        approver_pub: str,
        admin_recovery_pub: Optional[str] = None,
    ):
        if maker_pub == approver_pub:
            raise ValueError("DUAL_CONTROL_VIOLATION: Maker and Approver public keys must be distinct.")
        if admin_recovery_pub and admin_recovery_pub in (maker_pub, approver_pub):
            raise ValueError("DUAL_CONTROL_VIOLATION: Admin Recovery key must be distinct from Maker and Approver keys.")
        self.data = {
            "schema_version": "batchseal.lock.v1",
            "org_name": org_name,
            "maker_pubkey": maker_pub,
            "approver_pubkey": approver_pub,
            "admin_recovery_pubkey": admin_recovery_pub,
            "events": [],
        }
        self._org_hmac_key = org_hmac_key

    @classmethod
    def from_dict(cls, data: dict, org_hmac_key: bytes) -> "PayeeLockfile":
        obj = cls(
            org_name=data["org_name"],
            org_hmac_key=org_hmac_key,
            maker_pub=data["maker_pubkey"],
            approver_pub=data["approver_pubkey"],
            admin_recovery_pub=data.get("admin_recovery_pubkey"),
        )
        obj.data = data
        return obj

    @classmethod
    def load(cls, path: Path, org_hmac_key: bytes) -> "PayeeLockfile":
        return cls.from_dict(json.loads(path.read_text(encoding="utf-8")), org_hmac_key)

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.data, indent=2) + "\n", encoding="utf-8")

    def head_hash(self) -> str:
        return "0" * 64 if not self.data["events"] else self.data["events"][-1]["event_hash"]

    def current_keys(self) -> Tuple[str, str]:
        """Return the active (maker_pubkey, approver_pubkey) after replaying any ROTATE_KEY events."""
        m_pub = self.data["maker_pubkey"]
        a_pub = self.data["approver_pubkey"]
        for ev in self.data.get("events", []):
            body = ev.get("body", {})
            if body.get("action") == "ROTATE_KEY":
                role = body.get("rotated_role")
                new_pub = body.get("new_pubkey")
                if role == "MAKER" and new_pub:
                    m_pub = new_pub
                elif role == "APPROVER" and new_pub:
                    a_pub = new_pub
        return m_pub, a_pub

    def build_upsert_body(
        self,
        *,
        payee_id: str,
        payee_name: str,
        rail: str,
        bank_id: str,
        account_id: str,
        historical_amounts_minor: List[int],
        last_paid_date: str,
        oob_method: str,
        oob_verifier: str,
        oob_note: str,
        timestamp: str,
    ) -> dict:
        return {
            "seq": len(self.data["events"]) + 1,
            "prev_hash": self.head_hash(),
            "timestamp": timestamp,
            "action": "UPSERT_PAYEE",
            "payee_id": payee_id.strip().upper(),
            "payee_name": payee_name.strip(),
            "name_skeleton": name_skeleton(payee_name),
            "rail": rail.upper(),
            "account_fingerprint": blind_account(self._org_hmac_key, rail, bank_id, account_id),
            "account_masked": mask_account(account_id),
            "historical_amounts_cents": historical_amounts_minor,
            "last_paid_date": last_paid_date,
            "oob_verification": {"method": oob_method, "verified_by": oob_verifier, "note": oob_note},
        }

    def propose_payee_update(
        self,
        *,
        maker_priv: Ed25519PrivateKey,
        payee_id: str,
        payee_name: str,
        rail: str,
        bank_id: str,
        account_id: str,
        historical_amounts_minor: List[int],
        last_paid_date: str,
        oob_method: str,
        oob_verifier: str,
        oob_note: str,
        timestamp: str,
    ) -> dict:
        """Step 1 (Maker device): create a blinded .proposal.json with zero raw account numbers."""
        active_maker, _ = self.current_keys()
        if public_key_b64(maker_priv) != active_maker:
            raise PermissionError("DUAL_CONTROL_VIOLATION: Invalid Maker key.")
        body = self.build_upsert_body(
            payee_id=payee_id,
            payee_name=payee_name,
            rail=rail,
            bank_id=bank_id,
            account_id=account_id,
            historical_amounts_minor=historical_amounts_minor,
            last_paid_date=last_paid_date,
            oob_method=oob_method,
            oob_verifier=oob_verifier,
            oob_note=oob_note,
            timestamp=timestamp,
        )
        return create_proposal(maker_priv, body)

    def approve_proposal(self, proposal: dict, approver_priv: Ed25519PrivateKey) -> str:
        """Step 2 (Approver device): verify Maker signature and countersign to append to lockfile."""
        active_maker, active_approver = self.current_keys()
        a_pub = public_key_b64(approver_priv)
        if a_pub != active_approver or a_pub == active_maker:
            raise PermissionError("DUAL_CONTROL_VIOLATION: Invalid or identical Approver key.")
        ok, msg = verify_proposal(proposal, active_maker)
        if not ok:
            raise PermissionError(f"PROPOSAL_VERIFICATION_FAILED: {msg}")
        body = proposal["body"]
        if body.get("seq") != len(self.data["events"]) + 1 or body.get("prev_hash") != self.head_hash():
            raise ValueError("LOCKFILE_STATE_DRIFT: Proposal sequence or prev_hash does not match lockfile head.")
        event_hash = proposal["event_hash"]
        self.data["events"].append({
            "body": body,
            "event_hash": event_hash,
            "maker_sig": proposal["maker_sig"],
            "approver_sig": sign_payload(approver_priv, {"event_hash": event_hash, "role": "APPROVER"}),
        })
        return event_hash

    def enroll_or_update_payee(
        self,
        *,
        maker_priv: Ed25519PrivateKey,
        approver_priv: Ed25519PrivateKey,
        payee_id: str,
        payee_name: str,
        rail: str,
        bank_id: str,
        account_id: str,
        historical_amounts_cents: List[int],
        last_paid_date: str,
        oob_method: str,
        oob_verifier: str,
        oob_note: str,
        timestamp: str,
    ) -> str:
        """Direct dual-signed enrollment convenience wrapper (validates distinct Maker and Approver keys)."""
        active_maker, active_approver = self.current_keys()
        m_pub = public_key_b64(maker_priv)
        a_pub = public_key_b64(approver_priv)
        if m_pub != active_maker or a_pub != active_approver or m_pub == a_pub:
            raise PermissionError("DUAL_CONTROL_VIOLATION: Invalid or identical Maker/Approver keys.")
        proposal = self.propose_payee_update(
            maker_priv=maker_priv,
            payee_id=payee_id,
            payee_name=payee_name,
            rail=rail,
            bank_id=bank_id,
            account_id=account_id,
            historical_amounts_minor=historical_amounts_cents,
            last_paid_date=last_paid_date,
            oob_method=oob_method,
            oob_verifier=oob_verifier,
            oob_note=oob_note,
            timestamp=timestamp,
        )
        return self.approve_proposal(proposal, approver_priv)

    def rotate_key(
        self,
        *,
        rotated_role: str,
        new_pubkey: str,
        admin_recovery_priv: Ed25519PrivateKey,
        surviving_priv: Ed25519PrivateKey,
        reason: str,
        timestamp: str,
    ) -> str:
        """Offline key-rotation ceremony requiring Admin Recovery Key + surviving keyholder."""
        if rotated_role not in ("MAKER", "APPROVER"):
            raise ValueError("rotated_role must be MAKER or APPROVER")
        admin_pub = self.data.get("admin_recovery_pubkey")
        if not admin_pub or public_key_b64(admin_recovery_priv) != admin_pub:
            raise PermissionError("RECOVERY_KEY_INVALID: Admin Recovery Key mismatch.")
        active_maker, active_approver = self.current_keys()
        surviving_role = "APPROVER" if rotated_role == "MAKER" else "MAKER"
        expected_surviving = active_approver if surviving_role == "APPROVER" else active_maker
        surviving_pub = public_key_b64(surviving_priv)
        if surviving_pub != expected_surviving:
            raise PermissionError(f"SURVIVING_KEY_INVALID: Expected active {surviving_role} key.")
        if new_pubkey in (expected_surviving, admin_pub):
            raise ValueError("DUAL_CONTROL_VIOLATION: New key must be distinct from surviving and admin keys.")

        body = {
            "seq": len(self.data["events"]) + 1,
            "prev_hash": self.head_hash(),
            "timestamp": timestamp,
            "action": "ROTATE_KEY",
            "rotated_role": rotated_role,
            "new_pubkey": new_pubkey,
            "surviving_role": surviving_role,
            "reason": reason,
        }
        event_hash = sha256_hex(canonical_json(body))
        self.data["events"].append({
            "body": body,
            "event_hash": event_hash,
            "admin_sig": sign_payload(admin_recovery_priv, {"event_hash": event_hash, "role": "ADMIN_RECOVERY"}),
            "surviving_sig": sign_payload(surviving_priv, {"event_hash": event_hash, "role": surviving_role}),
        })
        return event_hash

    def verify_integrity(self) -> Tuple[bool, List[str]]:
        errors: List[str] = []
        m_pub = self.data.get("maker_pubkey", "")
        a_pub = self.data.get("approver_pubkey", "")
        admin_pub = self.data.get("admin_recovery_pubkey", "")
        if not m_pub or not a_pub or m_pub == a_pub:
            return False, ["LOCKFILE_DUAL_CONTROL_KEYS_INVALID"]

        expected_prev = "0" * 64
        for idx, ev in enumerate(self.data.get("events", []), 1):
            body = ev.get("body", {})
            if body.get("seq") != idx:
                errors.append(f"LOCKFILE_SEQ_TAMPERED_AT_{idx}")
            if body.get("prev_hash") != expected_prev:
                errors.append(f"LOCKFILE_HASH_CHAIN_BROKEN_AT_{idx}")
            recomputed = sha256_hex(canonical_json(body))
            if recomputed != ev.get("event_hash"):
                errors.append(f"LOCKFILE_BODY_MODIFIED_AT_{idx}")

            action = body.get("action", "UPSERT_PAYEE")
            if action == "ROTATE_KEY":
                surviving_role = body.get("surviving_role", "")
                expected_surv = a_pub if surviving_role == "APPROVER" else m_pub
                if not admin_pub or not verify_signature(admin_pub, {"event_hash": recomputed, "role": "ADMIN_RECOVERY"}, ev.get("admin_sig", "")):
                    errors.append(f"LOCKFILE_ADMIN_SIG_INVALID_AT_{idx}")
                if not verify_signature(expected_surv, {"event_hash": recomputed, "role": surviving_role}, ev.get("surviving_sig", "")):
                    errors.append(f"LOCKFILE_SURVIVING_SIG_INVALID_AT_{idx}")
                if body.get("rotated_role") == "MAKER":
                    m_pub = body.get("new_pubkey", m_pub)
                elif body.get("rotated_role") == "APPROVER":
                    a_pub = body.get("new_pubkey", a_pub)
                if m_pub == a_pub:
                    errors.append(f"LOCKFILE_ROTATED_DUAL_CONTROL_VIOLATION_AT_{idx}")
            else:
                if not verify_signature(m_pub, {"event_hash": recomputed, "role": "MAKER"}, ev.get("maker_sig", "")):
                    errors.append(f"LOCKFILE_MAKER_SIG_INVALID_AT_{idx}")
                if not verify_signature(a_pub, {"event_hash": recomputed, "role": "APPROVER"}, ev.get("approver_sig", "")):
                    errors.append(f"LOCKFILE_APPROVER_SIG_INVALID_AT_{idx}")
            expected_prev = recomputed

        return (len(errors) == 0), errors

    def materialized_state(self):
        by_id: Dict[str, dict] = {}
        by_skel: Dict[str, dict] = {}
        for ev in self.data["events"]:
            b = ev["body"]
            if b.get("action", "UPSERT_PAYEE") != "UPSERT_PAYEE":
                continue
            rec = dict(b)
            if b.get("payee_id"):
                by_id[b["payee_id"]] = rec
            if b.get("name_skeleton"):
                by_skel[b["name_skeleton"]] = rec
        by_fp: Dict[str, List[str]] = {}
        seen = set()
        for rec in list(by_id.values()) + list(by_skel.values()):
            key = rec["payee_id"] or rec["name_skeleton"]
            if key in seen:
                continue
            seen.add(key)
            by_fp.setdefault(rec["account_fingerprint"], []).append(key)
        return by_id, by_skel, by_fp
