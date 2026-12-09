"""UK Bacs Standard 18 parser (80-byte labels, 100/106-byte data, CONTRA filtering, BYO modulus)."""
from __future__ import annotations

from typing import List, Optional, Tuple

from batchseal.crypto.primitives import sha256_hex
from batchseal.models import ParsedPaymentFile, PaymentEntry
from batchseal.parsers.checksums import SYNTHETIC_UK_MODULUS_TABLE, uk_modulus_check


def parse_uk_bacs_std18(
    raw_bytes: bytes,
    uk_modulus_table: Optional[List[Tuple[int, int, str, List[int]]]] = SYNTHETIC_UK_MODULUS_TABLE,
    **_,
) -> ParsedPaymentFile:
    file_hash = sha256_hex(raw_bytes)
    structural_errors: List[str] = []
    entries: List[PaymentEntry] = []

    try:
        text = raw_bytes.decode("ascii")
    except UnicodeDecodeError:
        return ParsedPaymentFile("UK_BACS_STD18", file_hash, [], ["NON_ASCII_IN_BACS_STD18"], [])

    lines = [ln for ln in text.splitlines() if ln != ""]
    if not lines:
        return ParsedPaymentFile("UK_BACS_STD18", file_hash, [], ["EMPTY_BACS_FILE"], [])

    flags = {k: False for k in ("VOL1", "HDR1", "HDR2", "UHL1", "EOF1", "EOF2", "UTL1")}
    work_code, proc_date, serial_num = "1 DAILY", "", "BACS"
    calc_deb_tot = calc_cred_tot = calc_deb_cnt = calc_cred_cnt = payee_seq = 0

    labels_seen = []
    for idx, ln in enumerate(lines, 1):
        if flags["UTL1"]:
            structural_errors.append("RECORD_AFTER_BACS_TRAILER")
        prefix = ln[:4]
        if prefix in flags:
            if flags[prefix]:
                structural_errors.append("DUPLICATE_BACS_LABEL")
            labels_seen.append(prefix)
            flags[prefix] = True
            if len(ln) != 80:
                structural_errors.append(f"BACS_LABEL_LEN_ERROR_LINE_{idx}: {prefix} len={len(ln)}")
            if prefix == "VOL1":
                serial_num = ln[4:10].strip()
            elif prefix == "UHL1":
                proc_date, work_code = ln[4:10].strip(), ln[28:37].strip()
            elif prefix == "UTL1" and len(ln) == 80:
                utl_deb_tot = int(ln[4:17]) if ln[4:17].isdigit() else -1
                utl_cred_tot = int(ln[17:30]) if ln[17:30].isdigit() else -1
                utl_deb_cnt = int(ln[30:37]) if ln[30:37].isdigit() else -1
                utl_cred_cnt = int(ln[37:44]) if ln[37:44].isdigit() else -1
                if utl_deb_tot != calc_deb_tot:
                    structural_errors.append("BACS_UTL1_DEBIT_TOTAL_MISMATCH")
                if utl_cred_tot != calc_cred_tot:
                    structural_errors.append("BACS_UTL1_CREDIT_TOTAL_MISMATCH")
                if utl_deb_cnt != calc_deb_cnt:
                    structural_errors.append("BACS_UTL1_DEBIT_COUNT_MISMATCH")
                if utl_cred_cnt != calc_cred_cnt:
                    structural_errors.append("BACS_UTL1_CREDIT_COUNT_MISMATCH")
        else:
            if not flags["UHL1"] or flags["EOF1"]:
                structural_errors.append("MISPLACED_BACS_DATA")
            if len(ln) not in (100, 106):
                structural_errors.append(f"BACS_DATA_RECORD_LEN_ERROR_LINE_{idx}: len={len(ln)}")
                continue
            dest_sc, dest_acct, tx_code = ln[0:6], ln[6:14], ln[15:17]
            orig_sc, orig_acct, free_fmt, amt_str = ln[17:23], ln[23:31], ln[31:35], ln[35:46]
            user_name, user_ref, dest_name = ln[46:64].strip(), ln[64:82].strip(), ln[82:100].strip()
            amt_pence = int(amt_str) if amt_str.isdigit() else 0
            if not amt_str.isdigit():
                structural_errors.append(f"BACS_INVALID_AMOUNT_LINE_{idx}")

            if tx_code in ("99", "Z4", "Z5"):
                direction = "CREDIT"
                calc_cred_tot += amt_pence
                calc_cred_cnt += 1
            elif tx_code in ("01", "17", "18", "19"):
                direction = "DEBIT"
                calc_deb_tot += amt_pence
                calc_deb_cnt += 1
            else:
                structural_errors.append(f"BACS_UNKNOWN_TX_CODE_LINE_{idx}: {tx_code}")
                continue

            if user_ref.upper() == "CONTRA" and dest_sc == orig_sc and dest_acct == orig_acct:
                continue

            ok_mod, mod_msg = uk_modulus_check(dest_sc, dest_acct, uk_modulus_table)
            if not ok_mod:
                structural_errors.append(f"BACS_LINE_{idx}_{mod_msg}")

            payee_seq += 1
            scheme = "FPS_STD18" if work_code.startswith("2 FPS") else "BACS_STD18"
            entries.append(PaymentEntry(
                rail="UK_BACS_STD18", batch_id=serial_num, entry_index=payee_seq,
                sec_or_scheme=f"{scheme}:{tx_code}", entry_description=free_fmt.strip() or user_name,
                direction=direction, payee_id=user_ref, payee_name=dest_name,
                bank_id=dest_sc, account_id=dest_acct, amount_minor=amt_pence,
                currency="GBP", effective_date=proc_date, trace_or_e2e_id=user_ref,
            ))

    if labels_seen != list(flags):
        structural_errors.append("BACS_LABEL_ORDER_INVALID")
    for lbl, seen in flags.items():
        if not seen:
            structural_errors.append(f"BACS_MISSING_LABEL_{lbl}")

    return ParsedPaymentFile("UK_BACS_STD18", file_hash, entries, structural_errors, [])
