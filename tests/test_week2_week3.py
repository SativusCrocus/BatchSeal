"""Tests for Week 2 (Annual Compliance Pack, Localhost Pro UI) & Week 3 (Freemius Offline Licensing)."""
from __future__ import annotations

import base64
import datetime
from http.client import HTTPConnection
import json
from pathlib import Path
import tempfile
import threading
import unittest
import zipfile

from batchseal.audit import verify_compliance_pack
from batchseal.crypto import generate_keypair
from batchseal.desktop import LOCAL_UI_HTML, create_local_server
from batchseal.licensing import check_local_entitlement, issue_offline_grace_token, start_local_trial


def _sample_nacha() -> bytes:
    lines = [
        f"101 {'021000021':>9}{'1987654321':>10}2612040930A094101{'FIRST MUNICIPAL BANK':<23}{'MAPLEVILLE TOWN':<23}{'':<8}",
        f"5220{'MAPLEVILLE TOWN':<16}{'':<20}{'1987654321':<10}PPD{'PAYROLL':<10}261205261205   1021000020000001",
        f"622122000247{'5501928374':<17}{320000:010d}{'EMP-001':<15}{'JANE SMITH':<22}  0021000020100001",
        f"8220{1:06d}{12200024:010d}{0:012d}{320000:012d}{'1987654321':<10}{'':<19}{'':<6}021000020000001",
        f"9{1:06d}{1:06d}{1:08d}{12200024:010d}{0:012d}{320000:012d}{'':<39}",
    ]
    lines.extend(["9" * 94] * 5)
    return ("\n".join(lines) + "\n").encode("ascii")


class TestWeek2AndWeek3(unittest.TestCase):
    def test_localhost_ui_zero_external_urls_and_end_to_end_api(self):
        self.assertNotIn("https://", LOCAL_UI_HTML)
        srv, port = create_local_server(0)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            def get_json(path):
                conn = HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", path)
                resp = conn.getresponse()
                data = json.loads(resp.read().decode("utf-8"))
                conn.close()
                return data

            def post_json(path, payload):
                conn = HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("POST", path, body=json.dumps(payload).encode("utf-8"), headers={"Content-Type": "application/json", "X-BatchSeal-Token": srv.session_token})
                resp = conn.getresponse()
                data = json.loads(resp.read().decode("utf-8"))
                conn.close()
                return data

            self.assertEqual(get_json("/api/health")["status"], "OK")

            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                srv.workspace = root.resolve()
                vault = root / "vault"
                certs = root / "certs"
                batch_b64 = base64.b64encode(_sample_nacha()).decode("ascii")

                self.assertEqual(post_json("/api/init-keys", {
                    "org_name": "UI Test Town", "out_dir": str(vault),
                    "maker_passphrase": "mp", "approver_passphrase": "ap", "admin_passphrase": "rp",
                })["status"], "INITIALIZED")

                self.assertEqual(post_json("/api/seed", {
                    "file_b64": batch_b64, "lockfile": str(vault / "payees.lock.json"),
                    "maker_key": str(vault / "maker.key.json"), "maker_passphrase": "mp",
                    "approver_key": str(vault / "approver.key.json"), "approver_passphrase": "ap",
                })["enrolled_count"], 1)

                pf = post_json("/api/preflight", {
                    "trust_checkpoint": __import__("batchseal").PayeeLockfile.load(vault / "payees.lock.json", b"").trust_checkpoint(),
                    "file_b64": batch_b64, "lockfile": str(vault / "payees.lock.json"),
                    "maker_key": str(vault / "maker.key.json"), "maker_passphrase": "mp",
                    "approver_key": str(vault / "approver.key.json"), "approver_passphrase": "ap",
                    "cert_out": str(certs / "2026-12-04.cert.json"), "html_out": str(certs / "2026-12-04.cert.html"),
                })
                self.assertEqual(pf["decision"], "PASS")

                pack_zip = root / "annual-pack.zip"
                exp = post_json("/api/export-pack", {
                    "lockfile": str(vault / "payees.lock.json"), "certs_dir": str(certs),
                    "out_zip": str(pack_zip), "audit_period": "FY2026",
                    "approver_key": str(vault / "approver.key.json"), "approver_passphrase": "ap",
                })
                self.assertEqual(exp["status"], "EXPORTED")
                self.assertEqual(exp["summary"]["certificate_count"], 1)

                ok, errs = verify_compliance_pack(pack_zip)
                self.assertTrue(ok, errs)

                with zipfile.ZipFile(pack_zip, "r") as zf:
                    for name in zf.namelist():
                        self.assertNotIn(b"5501928374", zf.read(name))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_freemius_local_trial_and_offline_grace_token(self):
        v_priv, v_pub = generate_keypair()
        t0 = datetime.datetime(2026, 12, 4, 12, 0, tzinfo=datetime.timezone.utc)
        with tempfile.TemporaryDirectory() as td:
            st = Path(td) / "license.json"
            start_local_trial(st, days=14, now_utc=t0)
            ok, tier, reason = check_local_entitlement(st, now_utc=t0 + datetime.timedelta(days=5))
            self.assertTrue(ok)
            self.assertEqual(tier, "PRO")
            self.assertEqual(reason, "LOCAL_TRIAL_ACTIVE")

            ok_exp, _, reason_exp = check_local_entitlement(st, now_utc=t0 + datetime.timedelta(days=15))
            self.assertFalse(ok_exp)
            self.assertEqual(reason_exp, "LOCAL_TRIAL_EXPIRED")

            tok = issue_offline_grace_token(vendor_signing_priv=v_priv, license_id="FS-1001", tier="PRACTICE", max_devices=15, valid_days=30, issued_at=t0)
            st.write_text(json.dumps(tok), encoding="utf-8")
            ok_g, tier_g, reason_g = check_local_entitlement(st, vendor_pubkey_b64=v_pub, now_utc=t0 + datetime.timedelta(days=20))
            self.assertTrue(ok_g)
            self.assertEqual(tier_g, "PRACTICE")
            self.assertEqual(reason_g, "FREEMIUS_OFFLINE_GRACE_VALID")

            tok["license"]["max_devices"] = 999
            st.write_text(json.dumps(tok), encoding="utf-8")
            ok_bad, _, reason_bad = check_local_entitlement(st, vendor_pubkey_b64=v_pub, now_utc=t0 + datetime.timedelta(days=1))
            self.assertFalse(ok_bad)
            self.assertEqual(reason_bad, "INVALID_OFFLINE_GRACE_SIGNATURE")


if __name__ == "__main__":
    unittest.main(verbosity=2)
