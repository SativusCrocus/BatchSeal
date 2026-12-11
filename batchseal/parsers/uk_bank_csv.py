"""UK Bank CSV Adapters (NatWest Bankline .txt, Barclays.Net, Lloyds, HSBCnet, Santander) + Xero truncation guard."""
from __future__ import annotations

import csv
import io
import re
from typing import Dict, List, Optional, Tuple

from batchseal.crypto.primitives import sha256_hex
from batchseal.models import ParsedPaymentFile, PaymentEntry
from batchseal.parsers.checksums import SYNTHETIC_UK_MODULUS_TABLE, uk_modulus_check

# Column mappings (0-indexed) for standard UK clearing bank bulk CSV layouts:
# (sort_code_col, account_col, payee_name_col, amount_col, ref_col)
UK_BANK_CSV_PROFILES: Dict[str, Tuple[int, int, int, int, int]] = {
    "UK_CSV_NATWEST_BANKLINE": (1, 2, 3, 4, 5),
    "UK_CSV_BARCLAYS_NET": (0, 1, 2, 3, 4),
    "UK_CSV_LLOYDS": (0, 1, 2, 3, 4),
    "UK_CSV_HSBCNET": (1, 2, 0, 3, 4),
    "UK_CSV_SANTANDER": (0, 1, 2, 3, 4),
}


def _clean_digits(val: str) -> str:
    return re.sub(r"\D", "", val or "")


def parse_uk_bank_csv(
    raw_bytes: bytes,
    profile: str = "UK_CSV_NATWEST_BANKLINE",
    uk_modulus_table: Optional[List[Tuple[int, int, str, List[int]]]] = SYNTHETIC_UK_MODULUS_TABLE,
    **_,
) -> ParsedPaymentFile:
    file_hash = sha256_hex(raw_bytes)
    structural_errors: List[str] = []
    rail_warnings: List[str] = []
    entries: List[PaymentEntry] = []

    if profile not in UK_BANK_CSV_PROFILES:
        return ParsedPaymentFile(profile, file_hash, [], [f"UNKNOWN_UK_CSV_PROFILE: {profile}"], [])

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        return ParsedPaymentFile(profile, file_hash, [], ["NON_UTF8_UK_CSV"], [])

    try:
        rows = [r for r in csv.reader(io.StringIO(text), strict=True) if any(cell.strip() for cell in r)]
    except csv.Error:
        return ParsedPaymentFile(profile, file_hash, [], ["MALFORMED_UK_CSV"], [])
    if not rows:
        return ParsedPaymentFile(profile, file_hash, [], ["EMPTY_UK_CSV_FILE"], [])

    sc_i, ac_i, nm_i, amt_i, ref_i = UK_BANK_CSV_PROFILES[profile]
    seq = 0

    for row_num, row in enumerate(rows, 1):
        # Only skip a recognisable header, never a malformed first payment.
        if row_num == 1 and len(row) > max(sc_i, ac_i, nm_i, amt_i, ref_i):
            labels = [re.sub(r"[^a-z]", "", cell.lower()) for cell in row]
            if (labels[sc_i] in {"sortcode", "beneficiarysortcode"}
                    and labels[ac_i] in {"account", "accountnumber", "accountno", "beneficiaryaccountnumber"}
                    and labels[amt_i] in {"amount", "amountgbp", "paymentamount", "paymentamountgbp"}):
                continue
        if len(row) <= max(sc_i, ac_i, nm_i, amt_i, ref_i):
            structural_errors.append(f"UK_CSV_ROW_{row_num}_TOO_FEW_COLUMNS")
            continue

        raw_sc = row[sc_i].strip()
        raw_ac = row[ac_i].strip()
        payee_name = row[nm_i].strip()
        raw_amt = row[amt_i].strip()
        ref = row[ref_i].strip()

        sc_digits = _clean_digits(raw_sc)
        ac_digits = _clean_digits(raw_ac)

        # Explicitly guard against Xero's 14-digit sort-code+account merge / Excel leading-zero stripping
        if len(sc_digits) >= 13 or len(ac_digits) >= 13:
            structural_errors.append(
                f"XERO_14DIGIT_MERGE_DETECTED_ROW_{row_num}: merged sort-code/account string detected"
            )
            continue
        if len(sc_digits) < 6 or len(ac_digits) < 8:
            rail_warnings.append(
                f"EXCEL_LEADING_ZERO_STRIP_RISK_ROW_{row_num}"
            )

        if not re.fullmatch(r"(?:[0-9]{6}|[0-9]{2}-[0-9]{2}-[0-9]{2})", raw_sc) or not re.fullmatch(r"[0-9]{8}", raw_ac):
            structural_errors.append(f"UK_CSV_INVALID_BANK_DETAILS_ROW_{row_num}")
            continue

        # Accept positive GBP amounts with exact penny precision, without rounding.
        if not re.fullmatch(r"£?(?:[0-9]{1,15}|[0-9]{1,3}(?:,[0-9]{3}){1,4})(?:\.[0-9]{1,2})?", raw_amt):
            structural_errors.append(f"UK_CSV_INVALID_AMOUNT_ROW_{row_num}")
            continue
        whole, _, fraction = raw_amt.removeprefix("£").replace(",", "").partition(".")
        amt_pence = int(whole) * 100 + int(fraction.ljust(2, "0"))
        if amt_pence <= 0:
            structural_errors.append(f"UK_CSV_INVALID_AMOUNT_ROW_{row_num}")
            continue
        if not payee_name:
            structural_errors.append(f"UK_CSV_MISSING_PAYEE_ROW_{row_num}")
            continue

        ok_mod, mod_msg = uk_modulus_check(sc_digits, ac_digits, uk_modulus_table)
        if not ok_mod:
            structural_errors.append(f"UK_CSV_ROW_{row_num}_{mod_msg}")
            continue

        seq += 1
        entries.append(PaymentEntry(
            rail=profile,
            batch_id=profile,
            entry_index=seq,
            sec_or_scheme=profile,
            entry_description=ref,
            direction="CREDIT",
            payee_id=ref or payee_name,
            payee_name=payee_name,
            bank_id=sc_digits,
            account_id=ac_digits,
            amount_minor=amt_pence,
            currency="GBP",
            effective_date="",
            trace_or_e2e_id=ref or f"ROW-{row_num}",
        ))

    if not entries:
        structural_errors.append("UK_CSV_NO_VALID_PAYMENTS")
    return ParsedPaymentFile(profile, file_hash, entries, structural_errors, rail_warnings)


def make_uk_csv_parser(profile: str):
    def _parser(raw_bytes: bytes, **kwargs) -> ParsedPaymentFile:
        return parse_uk_bank_csv(raw_bytes, profile=profile, **kwargs)
    return _parser
