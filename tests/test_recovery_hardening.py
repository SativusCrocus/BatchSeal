"""Regression tests for the initial production-hardening pass."""
import json
from http.client import HTTPConnection
from pathlib import Path
import tempfile
import threading
import unittest

from batchseal.desktop import create_local_server
from batchseal.engine import PracticeVaultManager
from batchseal.parsers import PARSERS


class TestRecoveryHardening(unittest.TestCase):
    def test_csv_invalid_amounts_and_first_row(self):
        parse = PARSERS["UK_CSV_NATWEST_BANKLINE"]
        for value in ("oops", "0", "-1", "1.001", "NaN", "Infinity", "1e3", "1,2"):
            with self.subTest(value=value):
                raw = f'BACS,123456,12345678,EXAMPLE,"{value}",INV1\n'.encode()
                parsed = parse(raw, uk_modulus_table=None)
                self.assertTrue(parsed.structural_errors)
                self.assertFalse(parsed.entries)
        good = parse(b"Type,SortCode,AccountNumber,PayeeName,AmountGBP,Reference\nBACS,12-34-56,00123456,EXAMPLE,1.01,INV1\n", uk_modulus_table=None)
        self.assertEqual(good.structural_errors, [])
        self.assertEqual(good.entries[0].amount_minor, 101)
        self.assertEqual(good.entries[0].account_id, "00123456")

    def test_csv_header_only_and_malformed_bank_details(self):
        parse = PARSERS["UK_CSV_NATWEST_BANKLINE"]
        for raw in (b"Type,SortCode,AccountNumber,PayeeName,AmountGBP,Reference\n",
                    b"BACS,12x3456,12345678,EXAMPLE,1.01,INV1\n",
                    b'BACS,123456,12345678,"EXAMPLE,1.01,INV1\n',
                    b"BACS,123456,1234567,EXAMPLE,1.01,INV1\n"):
            with self.subTest(raw=raw):
                parsed = parse(raw, uk_modulus_table=None)
                self.assertTrue(parsed.structural_errors)
                self.assertFalse(parsed.entries)
                self.assertNotIn("1234567", " ".join(parsed.rail_warnings))

    def test_practice_rejects_paths_and_existing_vault(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mgr = PracticeVaultManager(root)
            def provision(slug):
                return mgr.provision_client_vault(client_slug=slug, client_name="Example",
                    maker_passphrase="maker", approver_passphrase="approver", admin_passphrase="admin")
            for slug in ("../escape", "/tmp/escape", "a/b", "a\\b", ".", "UPPER", "con", ""):
                with self.subTest(slug=slug), self.assertRaises(ValueError):
                    provision(slug)
            existing = root / "clients" / "existing"
            existing.mkdir(parents=True)
            marker = existing / "maker.key.json"
            marker.write_text("do not overwrite", encoding="utf-8")
            with self.assertRaises(FileExistsError):
                provision("existing")
            self.assertEqual(marker.read_text(encoding="utf-8"), "do not overwrite")
            self.assertEqual(mgr.list_clients(), [])

    def test_loopback_request_boundary(self):
        srv, port = create_local_server(0)
        worker = threading.Thread(target=srv.serve_forever, daemon=True)
        worker.start()
        def request(method, path, headers=None, body=None):
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request(method, path, body=body, headers=headers or {})
                res = conn.getresponse()
                return res.status, res.read()
            finally:
                conn.close()
        try:
            status, html = request("GET", "/")
            self.assertEqual(status, 200)
            self.assertIn(srv.session_token.encode(), html)
            self.assertEqual(request("GET", "/", {"Host": "evil.example"})[0], 403)
            headers = {"Content-Type": "application/json", "X-BatchSeal-Token": srv.session_token}
            self.assertEqual(request("POST", "/api/inspect", {"Content-Type": "application/json"}, "{}")[0], 403)
            self.assertEqual(request("POST", "/api/inspect", dict(headers, Origin="https://evil.example"), "{}")[0], 403)
            self.assertEqual(request("POST", "/api/inspect", dict(headers, Host="evil.example"), "{}")[0], 403)
            self.assertEqual(request("POST", "/api/inspect", dict(headers, **{"Content-Type": "text/plain"}), "{}")[0], 415)
            self.assertEqual(request("POST", "/api/inspect", headers, "[]")[0], 400)
            self.assertEqual(request("POST", "/unknown", headers, "{}")[0], 404)
        finally:
            srv.shutdown()
            srv.server_close()
            worker.join(timeout=5)
