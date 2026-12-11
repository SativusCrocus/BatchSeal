"""Client-bound local workflows. A shared OS operator workspace, not user tenancy."""
import base64
from dataclasses import asdict
import datetime as dt
import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets

from batchseal.audit.certificate import issue_audit_certificate
from batchseal.audit.pack import export_annual_compliance_pack
from batchseal.crypto.keystore import load_encrypted_key, save_encrypted_key
from batchseal.crypto.primitives import generate_keypair, sha256_hex
from batchseal.engine.backup import encrypt_backup, decrypt_backup
from batchseal.engine.lockfile import PayeeLockfile
from batchseal.engine.practice import PracticeVaultManager
from batchseal.engine.preflight import run_batchseal_preflight
from batchseal.parsers import PARSERS
from batchseal.storage import atomic_json, contained_path, exclusive_lock, read_bytes, read_json


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


class PracticeService:
    def __init__(self, root: Path, secret: str, allow_signed_evidence=True):
        if root.is_symlink():
            raise ValueError("SYMLINK_PRACTICE_ROOT_REJECTED")
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.manager = PracticeVaultManager(self.root)
        self.secret = secret.encode()
        self.allow_signed_evidence = allow_signed_evidence

    def context(self, slug):
        return hmac.new(self.secret, slug.encode(), hashlib.sha256).hexdigest()

    def clients(self):
        result = []
        for meta in self.manager.list_clients():
            slug = meta["client_slug"]
            item = {"client_slug": slug, "client_name": meta["client_name"], "archived": bool(meta.get("archived"))}
            try:
                path = self.manager.client_directory(slug, allow_archived=True)
                records = self._records(path)
                item.update(verification_count=len(records), incidents=sum(r["report"]["decision"] != "PASS" for r in records))
            except (ValueError, OSError, KeyError):
                item["error"] = "CLIENT_REQUIRES_REVIEW"
            result.append(item)
        return result

    @staticmethod
    def _file(cdir, name):
        return contained_path(cdir, name)

    def _records(self, cdir):
        path = self._file(cdir, "history.json")
        return read_json(path) if path.exists() else []

    def _lockfile(self, cdir, key=b""):
        lf = PayeeLockfile.load(self._file(cdir, "payees.lock.json"), key)
        if not lf.verify_integrity()[0]:
            raise ValueError("REGISTRY_INTEGRITY_FAILED")
        return lf

    def _key(self, cdir, role, password, lf):
        names = {"MAKER": "maker.key.json", "APPROVER": "approver.key.json", "ADMIN_RECOVERY": "admin_recovery.key.json"}
        key, pub, org = load_encrypted_key(self._file(cdir, names[role]), password)
        expected = {"MAKER": lf.current_keys()[0], "APPROVER": lf.current_keys()[1], "ADMIN_RECOVERY": lf.data["admin_recovery_pubkey"]}
        if pub != expected[role]:
            raise ValueError("KEY_DOES_NOT_BELONG_TO_ACTIVE_CLIENT_ROLE")
        return key, pub, org

    def _ensure_no_active_duplicate(self, lf, except_slug=None):
        identity = tuple(lf.data[k] for k in ("maker_pubkey", "approver_pubkey", "admin_recovery_pubkey"))
        for meta in self.manager.list_clients():
            if meta["client_slug"] == except_slug or meta.get("archived"):
                continue
            other = self._lockfile(self.manager.client_directory(meta["client_slug"]))
            other_identity = tuple(other.data[k] for k in ("maker_pubkey", "approver_pubkey", "admin_recovery_pubkey"))
            if identity == other_identity:
                raise ValueError("ARCHIVE_ORIGINAL_CLIENT_BEFORE_RECOVERY")

    def _details(self, slug, cdir, lf):
        checkpoint_path = contained_path(self.root, f"trust/{slug}.json")
        checkpoint = read_json(checkpoint_path) if checkpoint_path.exists() else None
        history = self._records(cdir)
        return {"client_slug": slug, "client_name": lf.data["org_name"], "context": self.context(slug),
                "head": lf.head_hash(), "beneficiaries": list(lf.materialized_state()[0].values()),
                "checkpoint_current": checkpoint is not None and lf.verify_checkpoint(checkpoint),
                "checkpoint_candidate": lf.trust_checkpoint(), "history": history,
                "mode": "SYNTHETIC_PILOT", "payment_authorisation": False}

    def handle(self, req):
        # Serialises client snapshots, registry mutations and index changes across local processes.
        with exclusive_lock(self.root / "operation"):
            return self._handle(req)

    def _handle(self, req):
        action = req["action"]
        if action == "list":
            return {"clients": self.clients(), "mode": "SYNTHETIC_PILOT"}
        if action == "create":
            for role in ("maker", "approver", "admin"):
                if len(req[role + "_passphrase"]) < 12:
                    raise ValueError("USE_AT_LEAST_12_CHARACTERS_FOR_EACH_PASSPHRASE")
            self.manager.provision_client_vault(client_slug=req["client_slug"], client_name=req["client_name"],
                maker_passphrase=req["maker_passphrase"], approver_passphrase=req["approver_passphrase"],
                admin_passphrase=req["admin_passphrase"])
            return {"status": "CLIENT_CREATED", "clients": self.clients()}
        if action == "restore":
            return self._restore(req)
        slug = req["client_slug"]
        cdir = self.manager.client_directory(slug, allow_archived=action in ("select", "unarchive", "backup"))
        lf = self._lockfile(cdir)
        if action == "select":
            return self._details(slug, cdir, lf)
        if not hmac.compare_digest(str(req.get("context", "")), self.context(slug)):
            raise ValueError("CLIENT_CONTEXT_MISMATCH_RESELECT_CLIENT")
        if req.get("expected_head") != lf.head_hash():
            raise ValueError("CLIENT_STATE_CHANGED_RESELECT_AND_REVIEW")
        if action in ("archive", "unarchive"):
            if action == "unarchive":
                self._ensure_no_active_duplicate(lf, except_slug=slug)
            self.manager.archive_client(slug, req.get("confirmation", ""), action == "archive")
            return {"status": "ARCHIVED" if action == "archive" else "RESTORED_TO_ACTIVE"}
        if action == "checkpoint":
            if req.get("confirmation") != slug or not lf.verify_checkpoint(req.get("checkpoint")):
                raise ValueError("REVIEWED_CHECKPOINT_MISMATCH")
            atomic_json(contained_path(self.root, f"trust/{slug}.json"), req["checkpoint"])
            return {"status": "REVIEWED_CHECKPOINT_IMPORTED", **self._details(slug, cdir, lf)}
        if action == "propose":
            maker, _, org = self._key(cdir, "MAKER", req["maker_passphrase"], lf)
            lf = self._lockfile(cdir, org)
            proposal = lf.propose_payee_update(maker_priv=maker, payee_id=req["payee_id"], payee_name=req["payee_name"],
                rail=req["rail"], bank_id=req["bank_id"], account_id=req["account_id"],
                historical_amounts_minor=req.get("history", []), last_paid_date=dt.date.today().isoformat(),
                oob_method="INDEPENDENT_CALLBACK", oob_verifier=req["verifier"], oob_note="", timestamp=now())
            if not lf._valid_payee(proposal["body"]):
                raise ValueError("INVALID_BENEFICIARY_DETAILS")
            # Pending proposals contain only blinded/masked accounts, never raw account bytes.
            atomic_json(self._file(cdir, "pending.proposal.json"), proposal)
            return {"status": "MAKER_PROPOSED", "proposal": proposal}
        if action == "pending":
            return {"proposal": read_json(self._file(cdir, "pending.proposal.json"))}
        if action == "approve":
            approver, _, _ = self._key(cdir, "APPROVER", req["approver_passphrase"], lf)
            proposal = req["proposal"]
            if req.get("confirmed_event_hash") != proposal.get("event_hash"):
                raise ValueError("REVIEW_PROPOSAL_BEFORE_APPROVAL")
            lf.approve_proposal(proposal, approver)
            lf.save(self._file(cdir, "payees.lock.json"))
            return {"status": "APPROVED_REVIEW_NEW_CHECKPOINT", **self._details(slug, cdir, lf)}
        if action in ("rotate", "finish-rotation"):
            admin, _, recovery_hmac = self._key(cdir, "ADMIN_RECOVERY", req["admin_passphrase"], lf)
            if req.get("confirmation") != slug:
                raise ValueError("TYPE_CLIENT_SLUG_TO_CONFIRM")
            staging = self._file(cdir, "rotation-next.key.json")
            if action == "rotate":
                role = req["role"]
                if role not in ("MAKER", "APPROVER") or len(req["new_passphrase"]) < 12:
                    raise ValueError("INVALID_ROTATION_ROLE_OR_PASSPHRASE")
                surviving_role = "APPROVER" if role == "MAKER" else "MAKER"
                surviving, _, _ = self._key(cdir, surviving_role, req["surviving_passphrase"], lf)
                if role == "MAKER" and (not recovery_hmac or len(recovery_hmac) != 32):
                    raise ValueError("LEGACY_RECOVERY_REQUIRES_SEPARATE_HMAC_BACKUP")
                new_key, new_pub = generate_keypair()
                save_encrypted_key(staging, role, new_key, req["new_passphrase"],
                                   org_hmac_key=recovery_hmac if role == "MAKER" else None)
                lf.rotate_key(rotated_role=role, new_pubkey=new_pub, admin_recovery_priv=admin,
                              surviving_priv=surviving, reason="Operator reviewed recovery rotation", timestamp=now())
                lf.save(self._file(cdir, "payees.lock.json"))
            # On a crash after registry commit, authenticate Recovery and promote only
            # a staged key whose public identity equals the signed active registry role.
            doc = read_json(staging, 16384)
            role = doc["role"]
            if role not in ("MAKER", "APPROVER") or doc["pubkey_b64"] != lf.current_keys()[0 if role == "MAKER" else 1]:
                raise ValueError("ROTATION_STAGE_NOT_BOUND_TO_ACTIVE_REGISTRY")
            active = self._file(cdir, role.lower() + ".key.json")
            # Preserve the prior encrypted key for historical evidence/recovery.
            old = read_bytes(active, 16384)
            from batchseal.storage import atomic_bytes
            archive = self._file(cdir, "retired/" + sha256_hex(old) + ".key.json")
            atomic_bytes(archive, old)
            atomic_bytes(active, read_bytes(staging, 16384))
            staging.unlink()
            return {"status": "KEY_ROTATED_REVIEW_NEW_CHECKPOINT", **self._details(slug, cdir, lf)}
        if action == "verify":
            _, maker_pub, org = self._key(cdir, "MAKER", req["maker_passphrase"], lf)
            lf = self._lockfile(cdir, org)
            raw = base64.b64decode(req["file_b64"], validate=True)
            cp_path = contained_path(self.root, f"trust/{slug}.json")
            cp = read_json(cp_path) if cp_path.exists() else None
            report = run_batchseal_preflight(raw, req["rail"], lf, org, uk_modulus_table=None,
                trusted_checkpoint=cp, trusted_maker_pubkey=maker_pub)
            records = self._records(cdir)
            if len(records) >= 1000:
                raise ValueError("HISTORY_LIMIT_EXPORT_AND_APPLY_RETENTION_POLICY")
            record = {"id": secrets.token_hex(16), "created_at": now(), "report": asdict(report),
                      "review": None, "client_slug": slug}
            # Preserve evidence of repeated exact files, without storing raw payment content.
            if any(r["report"]["file_sha256"] == report.file_sha256 for r in records):
                from batchseal.models import Finding
                report.findings.append(Finding("R07_DUPLICATE_FILE", "HIGH", None, "FILE", "Exact file was previously verified; review prior history before release."))
                if report.decision == "PASS":
                    report.decision = "HOLD_FOR_APPROVAL"
                record["report"] = asdict(report)
            if req.get("approver_passphrase") and self.allow_signed_evidence:
                approver, pub, _ = self._key(cdir, "APPROVER", req["approver_passphrase"], lf)
                cert = issue_audit_certificate(report, approver, pub, req.get("approver_name", "Pilot approver"))
                atomic_json(self._file(cdir, f"certs/{record['id']}.cert.json"), cert)
                record["certificate"] = cert
            if req.get("approver_passphrase") and not self.allow_signed_evidence:
                record["certificate_notice"] = "PRO_ENTITLEMENT_REQUIRED_FINDINGS_UNCHANGED"
            records.append(record)
            atomic_json(self._file(cdir, "history.json"), records)
            return {"status": "VERIFIED", "record": record, "payment_authorisation": False}
        if action == "review":
            records = self._records(cdir)
            target = next((r for r in records if r["id"] == req["record_id"]), None)
            if target is None:
                raise ValueError("UNKNOWN_VERIFICATION")
            if not isinstance(req["note"], str) or not 1 <= len(req["note"]) <= 2000:
                raise ValueError("REVIEW_NOTE_REQUIRED_MAX_2000_CHARACTERS")
            target["review"] = {"note": req["note"], "at": now(), "status": "REVIEWED_NOT_AUTHORISED"}
            atomic_json(self._file(cdir, "history.json"), records)
            return {"status": "REVIEW_RECORDED_DECISION_UNCHANGED"}
        if action == "export":
            approver, _, _ = self._key(cdir, "APPROVER", req["approver_passphrase"], lf)
            dest = self._file(cdir, "exports/evidence.zip")
            export_annual_compliance_pack(lockfile_path=self._file(cdir, "payees.lock.json"),
                certs_dir=self._file(cdir, "certs"), out_zip_path=dest, approver_priv=approver,
                approver_name=req.get("approver_name", "Pilot approver"), audit_period=req.get("period", "Pilot"))
            return {"filename": slug + "-evidence.zip", "file_b64": base64.b64encode(read_bytes(dest)).decode()}
        if action == "backup":
            names = ["payees.lock.json", "maker.key.json", "approver.key.json", "admin_recovery.key.json", "history.json", "pending.proposal.json"]
            certdir = self._file(cdir, "certs")
            if certdir.exists():
                names += ["certs/" + f.name for f in certdir.glob("*.cert.json")]
            retired = self._file(cdir, "retired")
            if retired.exists():
                names += ["retired/" + f.name for f in retired.glob("*.key.json")]
            files = {n: base64.b64encode(read_bytes(self._file(cdir, n))).decode() for n in names if self._file(cdir, n).exists()}
            snapshot = {"schema": "batchseal.snapshot.v1", "client_name": lf.data["org_name"], "files": files}
            raw = encrypt_backup(snapshot, req["backup_passphrase"])
            return {"filename": slug + ".bsbackup", "file_b64": base64.b64encode(raw).decode()}
        raise ValueError("UNKNOWN_PRACTICE_ACTION")

    def _restore(self, req):
        snapshot = decrypt_backup(base64.b64decode(req["file_b64"], validate=True), req["backup_passphrase"])
        if snapshot.get("schema") != "batchseal.snapshot.v1" or not isinstance(snapshot.get("files"), dict):
            raise ValueError("INVALID_BACKUP_SCHEMA")
        files = snapshot["files"]
        required = {"payees.lock.json", "maker.key.json", "approver.key.json", "admin_recovery.key.json"}
        allowed = required | {"history.json", "pending.proposal.json"}
        if not required <= files.keys() or len(files) > 1106:
            raise ValueError("INVALID_BACKUP_FILES")
        if any(n not in allowed and not re.fullmatch(r"(?:certs/[a-f0-9]{32}\.cert|retired/[a-f0-9]{64}\.key)\.json", n) for n in files):
            raise ValueError("UNEXPECTED_BACKUP_PATH")
        decoded = {n: base64.b64decode(v, validate=True) for n, v in files.items()}
        lf = PayeeLockfile.from_dict(json.loads(decoded["payees.lock.json"]), b"")
        if not lf.verify_checkpoint(req["checkpoint"]):
            raise ValueError("RESTORE_REQUIRES_CURRENT_INDEPENDENT_CHECKPOINT")
        self._ensure_no_active_duplicate(lf)
        slug = req["client_slug"]
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", slug) or req.get("confirmation") != slug:
            raise ValueError("INVALID_RESTORE_CLIENT_OR_CONFIRMATION")
        with exclusive_lock(self.manager.index_path):
            idx = self.manager._load_index()
            if slug in idx or len(idx) >= self.manager.max_clients:
                raise ValueError("RESTORE_REQUIRES_UNUSED_CLIENT_SLUG_AND_CAPACITY")
            dest = contained_path(self.root, "clients/" + slug)
            dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            dest.mkdir(mode=0o700)
            from batchseal.storage import atomic_bytes
            for name, raw in decoded.items():
                atomic_bytes(contained_path(dest, name), raw)
            # History is explicitly re-bound to the recovery slug; signed certificates stay unchanged.
            if "history.json" in files:
                records = self._records(dest)
                for r in records:
                    r["client_slug"] = slug
                atomic_json(dest / "history.json", records)
            idx[slug] = {"client_slug": slug, "client_name": lf.data["org_name"], "restored_at": now()}
            self.manager._save_index(idx)
        # A restore never silently installs a pin: re-import the independent checkpoint after review.
        return {"status": "RESTORED_REVIEW_AND_IMPORT_CHECKPOINT", "clients": self.clients()}
