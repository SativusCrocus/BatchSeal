"""Regression coverage for trust pins, evidence signer binding and atomic saves."""
import copy
import json
from pathlib import Path
import tempfile
import unittest

from batchseal.audit.certificate import issue_audit_certificate, verify_audit_certificate
from batchseal.crypto.primitives import generate_keypair
from batchseal.crypto.keystore import save_encrypted_key, load_encrypted_key
from batchseal.engine.lockfile import PayeeLockfile
from batchseal.engine.preflight import run_batchseal_preflight


class TestTrustAndStorage(unittest.TestCase):
    def setUp(self):
        self.m, mp = generate_keypair()
        self.a, ap = generate_keypair()
        self.h = b"x" * 32
        self.lf = PayeeLockfile("Example", self.h, mp, ap)
        self.raw = b"BACS,123456,12345678,EXAMPLE,1.01,INV1\n"
        self.rail = "UK_CSV_NATWEST_BANKLINE"

    def enroll(self, lf):
        lf.enroll_or_update_payee(maker_priv=self.m, approver_priv=self.a, payee_id="INV1",
            payee_name="EXAMPLE", rail=self.rail, bank_id="123456", account_id="12345678",
            historical_amounts_cents=[101], last_paid_date="2026-12-04",
            oob_method="CALLBACK", oob_verifier="Reviewer", oob_note="", timestamp="2026-12-04T00:00:00Z")

    def preflight(self, lf, checkpoint):
        return run_batchseal_preflight(self.raw, self.rail, lf, self.h,
            eval_date="2026-12-04", uk_modulus_table=None, trusted_checkpoint=checkpoint)

    def test_checkpoint_rejects_rollback_and_replacement(self):
        stale = PayeeLockfile.from_dict(copy.deepcopy(self.lf.data), self.h)
        self.enroll(self.lf)
        checkpoint = self.lf.trust_checkpoint()
        self.assertEqual(self.preflight(self.lf, checkpoint).decision, "PASS")
        self.assertEqual(self.preflight(stale, checkpoint).decision, "BLOCK_FAIL_CLOSED")
        _, mp = generate_keypair()
        _, ap = generate_keypair()
        replacement = PayeeLockfile("Example", self.h, mp, ap)
        self.assertEqual(self.preflight(replacement, checkpoint).decision, "BLOCK_FAIL_CLOSED")

    def test_certificate_pin_and_key_match(self):
        from batchseal.crypto.primitives import public_key_b64
        self.enroll(self.lf)
        rep = self.preflight(self.lf, self.lf.trust_checkpoint())
        cert = issue_audit_certificate(rep, self.a, public_key_b64(self.a), "Approver")
        self.assertTrue(verify_audit_certificate(cert, self.raw,
            trusted_approver_pubkey=public_key_b64(self.a), trusted_head_hash=self.lf.head_hash())[0])
        _, stranger = generate_keypair()
        self.assertFalse(verify_audit_certificate(cert, trusted_approver_pubkey=stranger)[0])
        self.assertFalse(verify_audit_certificate(cert, trusted_head_hash="0" * 64)[0])
        with self.assertRaises(ValueError):
            issue_audit_certificate(rep, self.a, stranger, "Approver")

    def test_stale_writer_and_key_overwrite_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / "payees.lock.json"
            self.lf.save(path)
            first = PayeeLockfile.load(path, self.h)
            second = PayeeLockfile.load(path, self.h)
            self.enroll(first)
            first.save(path)
            with self.assertRaises(ValueError):
                second.save(path)
            self.assertEqual(PayeeLockfile.load(path, self.h).head_hash(), first.head_hash())
            keypath = root / "maker.key.json"
            save_encrypted_key(keypath, "MAKER", self.m, "test", org_hmac_key=self.h)
            original = keypath.read_bytes()
            with self.assertRaises(FileExistsError):
                save_encrypted_key(keypath, "MAKER", self.m, "other")
            self.assertEqual(keypath.read_bytes(), original)
            bad = json.loads(original)
            bad["kdf"]["n"] = 2**30
            keypath.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_encrypted_key(keypath, "test")
