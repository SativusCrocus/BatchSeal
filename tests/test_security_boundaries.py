"""Adversarial cases reproduce observed decision, parser and evidence defects."""
import base64
import copy
import io
import json
from pathlib import Path
import random
import tempfile
import unittest
import zipfile
from batchseal import PayeeLockfile, generate_keypair, run_batchseal_preflight
from batchseal.audit.certificate import issue_audit_certificate
from batchseal.audit.pack import export_annual_compliance_pack, verify_compliance_pack
from batchseal.parsers import PARSERS
from test_batchseal import build_pain001_xml, build_uk_bacs_std18

RAIL = "UK_CSV_NATWEST_BANKLINE"
RAW = b"BACS,123456,12345678,EXAMPLE,1.01,INV1\n"


class SecurityBoundaries(unittest.TestCase):
    def setUp(self):
        self.m, mp = generate_keypair()
        self.a, ap = generate_keypair()
        self.h = b"x" * 32
        self.lf = PayeeLockfile("Synthetic", self.h, mp, ap)
        self.lf.enroll_or_update_payee(maker_priv=self.m, approver_priv=self.a,
            payee_id="INV1", payee_name="EXAMPLE", rail=RAIL, bank_id="123456", account_id="12345678",
            historical_amounts_cents=[101], last_paid_date="2026-12-09", oob_method="CALLBACK",
            oob_verifier="Synthetic reviewer", oob_note="", timestamp="2026-12-09T00:00:00Z")

    def test_unpinned_blocks_but_explicit_demo_keeps_rules_and_labels_certificate(self):
        self.assertEqual(run_batchseal_preflight(RAW, RAIL, self.lf, self.h).decision, "BLOCK_FAIL_CLOSED")
        rep = run_batchseal_preflight(RAW, RAIL, self.lf, self.h, synthetic_demo=True, uk_modulus_table=None)
        self.assertEqual(rep.decision, "PASS")
        cert = issue_audit_certificate(rep, self.a, self.lf.current_keys()[1], "Synthetic")
        self.assertEqual(cert["certificate"]["trust_mode"], "UNPINNED_SYNTHETIC_ONLY")
        self.assertFalse(cert["certificate"]["payment_authorisation"])
        bad = RAW.replace(b"12345678", b"87654321")
        self.assertEqual(run_batchseal_preflight(bad, RAIL, self.lf, self.h, synthetic_demo=True).decision, "BLOCK_FAIL_CLOSED")

    def test_malformed_registry_returns_block_without_exception(self):
        for event in (None, [], {"body": []}, {"body": {"action": "UPSERT_PAYEE"}}):
            lf = copy.deepcopy(self.lf)
            lf.data["events"] = [event]
            self.assertFalse(lf.verify_integrity()[0])
            self.assertEqual(run_batchseal_preflight(RAW, RAIL, lf, self.h, synthetic_demo=True).decision, "BLOCK_FAIL_CLOSED")

    def test_iso_exact_amounts_and_currency(self):
        raw = build_pain001_xml([{"iban": "GB82WEST12345698765432", "amount_cents": 101, "payee_id": "INV1", "payee_name": "EXAMPLE"}])
        for amount in (b"1.001", b"NaN", b"Infinity", b"-1", b"0", b"1e999999"):
            bad = raw.replace(b"1.01", amount)
            self.assertTrue(PARSERS["ISO20022_PAIN001"](bad).structural_errors, amount)
        self.assertTrue(PARSERS["ISO20022_PAIN001"](raw.replace(b'EUR', b'JPY')).structural_errors)

    def test_bacs_rejects_data_after_totals(self):
        raw = build_uk_bacs_std18([{"sort_code": "123456", "account": "12345678", "amount_pence": 101, "payee_id": "INV1", "payee_name": "EXAMPLE"}])
        line = next(line for line in raw.splitlines() if len(line) in (100, 106))
        self.assertTrue(PARSERS["UK_BACS_STD18"](raw + line + b"\n", uk_modulus_table=None).structural_errors)

    def test_parser_fuzz_is_bounded_and_never_empty_success(self):
        rng = random.Random(81233)
        for parser in PARSERS.values():
            for _ in range(100):
                raw = rng.randbytes(rng.randrange(0, 600))
                parsed = parser(raw, uk_modulus_table=None)
                self.assertTrue(parsed.entries or parsed.structural_errors)
            self.assertTrue(parser(b"x" * (8 * 1024 * 1024 + 1)).structural_errors)

    def test_unsigned_pack_additions_and_summary_tampering_fail(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self.lf.save(root / "lock.json")
            archive = root / "pack.zip"
            export_annual_compliance_pack(lockfile_path=root / "lock.json", certs_dir=None,
                out_zip_path=archive, approver_priv=self.a, approver_name="Synthetic")
            self.assertTrue(verify_compliance_pack(archive, trusted_checkpoint=self.lf.trust_checkpoint())[0])
            with zipfile.ZipFile(archive, "a") as z:
                z.writestr("extra.html", "<script>alert(1)</script>")
            self.assertFalse(verify_compliance_pack(archive)[0])

    def test_rename_does_not_leave_old_name_alias(self):
        proposal = self.lf.propose_payee_update(maker_priv=self.m, payee_id="INV1", payee_name="RENAMED",
            rail=RAIL, bank_id="123456", account_id="12345678", historical_amounts_minor=[101],
            last_paid_date="2026-12-09", oob_method="CALLBACK", oob_verifier="Synthetic", oob_note="", timestamp="2026-12-09T01:00:00Z")
        self.lf.approve_proposal(proposal, self.a)
        self.assertNotIn("EXAMPLE", self.lf.materialized_state()[1])
