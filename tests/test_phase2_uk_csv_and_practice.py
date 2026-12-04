"""Tests for Phase 2 UK Bank CSV Adapters (incl. Xero 14-digit merge guard) and Practice Multi-Client Vaults."""
from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from batchseal.crypto import load_encrypted_key
from batchseal.engine import PracticeVaultManager
from batchseal.parsers import PARSERS, SYNTHETIC_UK_MODULUS_TABLE, uk_modulus_check


def _valid_uk_acct(sc: str) -> str:
    for n in range(10000100, 10000500):
        ac = f"{n:08d}"
        if uk_modulus_check(sc, ac, SYNTHETIC_UK_MODULUS_TABLE)[0]:
            return ac
    raise RuntimeError("No valid UK account")


class TestPhase2UKCsvAndPractice(unittest.TestCase):
    def test_uk_bank_csv_profiles_and_xero_truncation_guard(self):
        acct = _valid_uk_acct("204512")
        bankline_csv = (
            f"Type,SortCode,AccountNumber,PayeeName,AmountGBP,Reference\n"
            f"BACS,204512,{acct},THAMES CIVILS LTD,15000.00,INV-001\n"
        ).encode("utf-8")
        parsed = PARSERS["UK_CSV_NATWEST_BANKLINE"](bankline_csv)
        self.assertEqual(parsed.structural_errors, [])
        self.assertEqual(len(parsed.entries), 1)
        self.assertEqual(parsed.entries[0].amount_minor, 1500000)

        # Xero 14-digit merged sort-code + account string must be blocked
        xero_merged = (
            "Type,SortCode,AccountNumber,PayeeName,AmountGBP,Reference\n"
            "BACS,20451210000105,,THAMES CIVILS LTD,15000.00,INV-001\n"
        ).encode("utf-8")
        bad = PARSERS["UK_CSV_NATWEST_BANKLINE"](xero_merged)
        self.assertTrue(any("XERO_14DIGIT_MERGE_DETECTED" in e for e in bad.structural_errors))

    def test_practice_vault_manager_isolates_client_salts_and_enforces_cap(self):
        with tempfile.TemporaryDirectory() as td:
            mgr = PracticeVaultManager(Path(td), max_clients=2)
            c1 = mgr.provision_client_vault(
                client_slug="acme-uk", client_name="Acme UK Ltd",
                maker_passphrase="m1", approver_passphrase="a1", admin_passphrase="r1",
            )
            c2 = mgr.provision_client_vault(
                client_slug="north-school", client_name="North School Trust",
                maker_passphrase="m2", approver_passphrase="a2", admin_passphrase="r2",
            )
            _, _, salt1 = load_encrypted_key(Path(c1["vault_dir"]) / "maker.key.json", "m1")
            _, _, salt2 = load_encrypted_key(Path(c2["vault_dir"]) / "maker.key.json", "m2")
            self.assertNotEqual(salt1, salt2)
            self.assertEqual(len(mgr.list_clients()), 2)

            with self.assertRaises(ValueError):
                mgr.provision_client_vault(
                    client_slug="third-client", client_name="Third Client",
                    maker_passphrase="m3", approver_passphrase="a3", admin_passphrase="r3",
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
