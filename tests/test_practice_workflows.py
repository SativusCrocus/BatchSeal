"""Synthetic integration tests exercise client isolation and full operational workflows."""
import base64
import json
from pathlib import Path
import tempfile
import unittest
from batchseal.desktop.practice import PracticeService
from batchseal.audit.pack import verify_compliance_pack
from test_security_boundaries import RAIL, RAW

PASSWORDS = {"maker_passphrase": "synthetic-maker-password", "approver_passphrase": "synthetic-approver-password", "admin_passphrase": "synthetic-recovery-password"}


class PracticeWorkflows(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.service = PracticeService(self.root / "practice", "synthetic-session")
        for slug in ("alpha", "beta"):
            self.service.handle({"action": "create", "client_slug": slug, "client_name": slug.title(), **PASSWORDS})
        self.select("alpha")

    def select(self, slug):
        self.selected = self.service.handle({"action": "select", "client_slug": slug})
        return self.selected

    def call(self, action, **kwargs):
        return self.service.handle({"action": action, "client_slug": self.selected["client_slug"],
            "context": self.selected["context"], "expected_head": self.selected["head"], **kwargs})

    def enroll(self):
        proposal = self.call("propose", maker_passphrase=PASSWORDS["maker_passphrase"], payee_id="INV1",
            payee_name="EXAMPLE", rail=RAIL, bank_id="123456", account_id="12345678", history=[101], verifier="Synthetic reviewer")["proposal"]
        self.call("approve", proposal=proposal, confirmed_event_hash=proposal["event_hash"], approver_passphrase=PASSWORDS["approver_passphrase"])
        self.select(self.selected["client_slug"])
        cp = self.selected["checkpoint_candidate"]
        self.call("checkpoint", checkpoint=cp, confirmation=self.selected["client_slug"])
        return cp

    def test_full_workflow_backup_restore_and_incident_review(self):
        cp = self.enroll()
        good = self.call("verify", file_b64=base64.b64encode(RAW).decode(), rail=RAIL,
                         maker_passphrase=PASSWORDS["maker_passphrase"], approver_passphrase=PASSWORDS["approver_passphrase"])
        self.assertEqual(good["record"]["report"]["decision"], "PASS")
        bad = self.call("verify", file_b64=base64.b64encode(RAW.replace(b"12345678", b"87654321")).decode(), rail=RAIL,
                        maker_passphrase=PASSWORDS["maker_passphrase"], approver_passphrase=PASSWORDS["approver_passphrase"])
        self.assertEqual(bad["record"]["report"]["decision"], "BLOCK_FAIL_CLOSED")
        self.call("review", record_id=bad["record"]["id"], note="Synthetic substitution investigated; file rejected.")
        evidence = self.call("export", approver_passphrase=PASSWORDS["approver_passphrase"], period="Synthetic")
        dest = self.root / "pack.zip"
        dest.write_bytes(base64.b64decode(evidence["file_b64"]))
        self.assertTrue(verify_compliance_pack(dest, trusted_checkpoint=cp)[0])
        backup = self.call("backup", backup_passphrase="separate-synthetic-backup")
        self.assertNotIn(b"EXAMPLE", base64.b64decode(backup["file_b64"]))
        self.call("archive", confirmation="alpha")
        restored = self.service.handle({"action": "restore", "client_slug": "recovered", "confirmation": "recovered",
            "file_b64": backup["file_b64"], "backup_passphrase": "separate-synthetic-backup", "checkpoint": cp})
        self.assertIn("RESTORED", restored["status"])
        state = self.select("recovered")
        self.assertEqual(len(state["history"]), 2)
        self.assertEqual(state["history"][1]["report"]["decision"], "BLOCK_FAIL_CLOSED")
        self.assertFalse(state["checkpoint_current"])
        self.assertNotIn(b"87654321", (self.root / "practice/clients/recovered/history.json").read_bytes())

    def test_context_key_and_history_cannot_cross_clients(self):
        self.enroll()
        alpha = self.selected
        self.select("beta")
        with self.assertRaises(ValueError):
            self.call("verify", context=alpha["context"], file_b64=base64.b64encode(RAW).decode(), rail=RAIL, maker_passphrase=PASSWORDS["maker_passphrase"])
        self.assertEqual(self.selected["history"], [])
        self.assertEqual(self.selected["beneficiaries"], [])
        from batchseal.crypto.keystore import load_encrypted_key
        alpha_dir = self.root / "practice/clients/alpha"
        beta_dir = self.root / "practice/clients/beta"
        self.assertNotEqual(load_encrypted_key(alpha_dir / "maker.key.json", PASSWORDS["maker_passphrase"])[2],
                            load_encrypted_key(beta_dir / "maker.key.json", PASSWORDS["maker_passphrase"])[2])

    def test_stale_head_archive_and_duplicate_file(self):
        before = self.selected["head"]
        self.enroll()
        with self.assertRaises(ValueError):
            self.call("checkpoint", checkpoint=self.selected["checkpoint_candidate"], confirmation="alpha", expected_head=before)
        args = dict(file_b64=base64.b64encode(RAW).decode(), rail=RAIL, maker_passphrase=PASSWORDS["maker_passphrase"])
        self.assertEqual(self.call("verify", **args)["record"]["report"]["decision"], "PASS")
        self.assertEqual(self.call("verify", **args)["record"]["report"]["decision"], "HOLD_FOR_APPROVAL")
        with self.assertRaises(ValueError):
            self.call("archive", confirmation="beta")
        self.call("archive", confirmation="alpha")
        with self.assertRaises(ValueError):
            self.call("verify", **args)
        self.call("unarchive", confirmation="alpha")
        self.assertEqual(len(self.select("alpha")["history"]), 2)

    def test_restore_requires_external_checkpoint_and_no_overwrite(self):
        cp = self.enroll()
        backup = self.call("backup", backup_passphrase="separate-synthetic-backup")
        request = {"action": "restore", "client_slug": "alpha", "confirmation": "alpha", "file_b64": backup["file_b64"],
                   "backup_passphrase": "separate-synthetic-backup", "checkpoint": cp}
        with self.assertRaises(ValueError):
            self.service.handle(request)
        request.update(client_slug="restored", confirmation="restored", checkpoint={**cp, "head_hash": "0" * 64})
        with self.assertRaises(ValueError):
            self.service.handle(request)

    def test_symlink_practice_root_rejected(self):
        alias = self.root / "alias"
        try:
            alias.symlink_to(self.root / "practice", target_is_directory=True)
        except OSError:
            self.skipTest("OS does not permit unprivileged symlinks")
        with self.assertRaises(ValueError):
            PracticeService(alias, "synthetic")

    def test_rotation_recovers_maker_hmac_and_preserves_history(self):
        self.enroll()
        old_head = self.selected["head"]
        self.call("rotate", role="MAKER", admin_passphrase=PASSWORDS["admin_passphrase"],
                  surviving_passphrase=PASSWORDS["approver_passphrase"], new_passphrase="new-synthetic-maker-password", confirmation="alpha")
        self.select("alpha")
        self.assertNotEqual(self.selected["head"], old_head)
        self.assertFalse(self.selected["checkpoint_current"])
        self.call("checkpoint", checkpoint=self.selected["checkpoint_candidate"], confirmation="alpha")
        result = self.call("verify", file_b64=base64.b64encode(RAW).decode(), rail=RAIL, maker_passphrase="new-synthetic-maker-password")
        self.assertEqual(result["record"]["report"]["decision"], "PASS")
        self.assertEqual(len(list((self.root / "practice/clients/alpha/retired").glob('*.key.json'))), 1)

    def test_interrupted_committed_rotation_can_be_finished_without_untrusted_key(self):
        from unittest.mock import patch
        self.enroll()
        with patch('batchseal.storage.atomic_bytes', side_effect=OSError('synthetic interrupted promotion')):
            with self.assertRaises(OSError):
                self.call('rotate', role='MAKER', admin_passphrase=PASSWORDS['admin_passphrase'],
                    surviving_passphrase=PASSWORDS['approver_passphrase'], new_passphrase='new-synthetic-maker-password', confirmation='alpha')
        self.select('alpha')
        self.assertTrue((self.root / 'practice/clients/alpha/rotation-next.key.json').exists())
        self.call('finish-rotation', admin_passphrase=PASSWORDS['admin_passphrase'], confirmation='alpha')
        self.select('alpha')
        self.call('checkpoint', checkpoint=self.selected['checkpoint_candidate'], confirmation='alpha')
        result = self.call('verify', file_b64=base64.b64encode(RAW).decode(), rail=RAIL, maker_passphrase='new-synthetic-maker-password')
        self.assertEqual(result['record']['report']['decision'], 'PASS')
        self.assertFalse((self.root / 'practice/clients/alpha/rotation-next.key.json').exists())

    def test_recovery_cannot_create_two_active_vaults_with_identical_keys(self):
        cp = self.enroll()
        backup = self.call('backup', backup_passphrase='separate-synthetic-backup')
        request = {'action': 'restore', 'client_slug': 'recovered', 'confirmation': 'recovered',
                   'file_b64': backup['file_b64'], 'backup_passphrase': 'separate-synthetic-backup', 'checkpoint': cp}
        with self.assertRaisesRegex(ValueError, 'ARCHIVE_ORIGINAL'):
            self.service.handle(request)
        self.call('archive', confirmation='alpha')
        self.service.handle(request)
        self.select('alpha')
        with self.assertRaisesRegex(ValueError, 'ARCHIVE_ORIGINAL'):
            self.call('unarchive', confirmation='alpha')
