import datetime as dt
from pathlib import Path
import tempfile
import unittest
from batchseal.crypto.primitives import generate_keypair, sign_payload
from batchseal.licensing.offline import LicenseStore, issue_license
from batchseal.licensing.provider import activation_request, classify_activation_response, LIVE_CHECKOUT_ENABLED


class Entitlements(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.private, self.public = generate_keypair()
        self.store = LicenseStore(Path(self.temp.name), self.public)
        self.time = dt.datetime(2026, 12, 9, tzinfo=dt.timezone.utc)
        self.device = self.store.status(self.time)["device_id"]

    def token(self, serial=1, device=None):
        return issue_license(self.private, license_id="synthetic-only", device_id=device or self.device,
            tier="PRACTICE", serial=serial, issued_at=self.time.isoformat(),
            expires_at=(self.time + dt.timedelta(days=10)).isoformat(),
            grace_until=(self.time + dt.timedelta(days=20)).isoformat(),
            refresh_after=(self.time + dt.timedelta(days=25)).isoformat())

    def test_activation_renewal_replay_expiry_and_clock_rollback(self):
        self.assertEqual(self.store.activate(self.token(), self.time)["tier"], "PRACTICE")
        with self.assertRaises(ValueError):
            self.store.activate(self.token(), self.time)
        self.assertEqual(self.store.activate(self.token(2), self.time)["tier"], "PRACTICE")
        self.assertEqual(self.store.status(self.time + dt.timedelta(days=12))["reason"], "GRACE_PERIOD")
        self.assertEqual(self.store.status(self.time + dt.timedelta(days=21))["tier"], "CORE")
        self.assertEqual(self.store.status(self.time)["reason"], "CLOCK_ROLLBACK_REVIEW_REQUIRED")

    def test_signature_device_and_revocation(self):
        with self.assertRaises(ValueError):
            self.store.activate(self.token(device="a" * 32), self.time)
        bad = self.token();bad["license"]["tier"] = "PRO"
        with self.assertRaises(ValueError):
            self.store.activate(bad, self.time)
        self.store.activate(self.token(), self.time)
        payload = {"schema": "batchseal.revocations.v1", "sequence": 1, "issued_at": self.time.isoformat(), "license_ids": ["synthetic-only"]}
        document = {"revocations": payload, "signature": sign_payload(self.private, payload)}
        self.assertEqual(self.store.revoke(document, self.time)["tier"], "CORE")
        with self.assertRaises(ValueError):
            self.store.revoke(document, self.time)
        with self.assertRaises(ValueError):
            self.store.activate(self.token(2), self.time)

    def test_provider_boundary_has_no_payment_fields_and_never_grants_entitlement(self):
        request = activation_request("123", self.device, "synthetic-not-a-real-key")
        self.assertEqual(set(request["json"]), {"uid", "license_key", "title"})
        self.assertFalse(LIVE_CHECKOUT_ENABLED)
        self.assertEqual(classify_activation_response({"error": {"code": "license_expired"}}), "REJECTED")
        self.assertEqual(classify_activation_response({"install": {"id": 1}, "license": {"id": 1}}), "FULFILMENT_REVIEW_REQUIRED")

    def test_expired_entitlement_never_changes_security_findings(self):
        import base64
        from batchseal.desktop.practice import PracticeService
        from test_security_boundaries import RAW, RAIL
        from test_practice_workflows import PASSWORDS
        service = PracticeService(Path(self.temp.name) / 'practice', 'session', allow_signed_evidence=False)
        service.handle({'action': 'create', 'client_slug': 'alpha', 'client_name': 'Synthetic', **PASSWORDS})
        state = service.handle({'action': 'select', 'client_slug': 'alpha'})
        result = service.handle({'action': 'verify', 'client_slug': 'alpha', 'context': state['context'],
            'expected_head': state['head'], 'file_b64': base64.b64encode(RAW).decode(), 'rail': RAIL,
            'maker_passphrase': PASSWORDS['maker_passphrase'], 'approver_passphrase': PASSWORDS['approver_passphrase']})
        self.assertEqual(result['record']['report']['decision'], 'BLOCK_FAIL_CLOSED')
        self.assertTrue(result['record']['report']['findings'])
        self.assertNotIn('certificate', result['record'])
        self.assertIn('FINDINGS_UNCHANGED', result['record']['certificate_notice'])
