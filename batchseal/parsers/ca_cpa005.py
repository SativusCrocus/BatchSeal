"""Canada Payments Standard 005 (CPA-005) EFT parser (1,464-byte logical records A/C/D/Z)."""
from __future__ import annotations

from typing import List

from batchseal.crypto.primitives import sha256_hex
from batchseal.models import ParsedPaymentFile, PaymentEntry
from batchseal.parsers.checksums import valid_ca_institution_id


def parse_ca_cpa005(raw_bytes: bytes, **_) -> ParsedPaymentFile:
    file_hash = sha256_hex(raw_bytes)
    structural_errors: List[str] = []
    entries: List[PaymentEntry] = []

    try:
        text = raw_bytes.decode("ascii")
    except UnicodeDecodeError:
        return ParsedPaymentFile("CA_CPA005", file_hash, [], ["NON_ASCII_IN_CA_CPA005"], [])

    lines = [ln for ln in text.splitlines() if ln != ""]
    if not lines:
        return ParsedPaymentFile("CA_CPA005", file_hash, [], ["EMPTY_CA_CPA005_FILE"], [])

    saw_a = saw_z = False
    file_creation_num, ccy = "0001", "CAD"
    calc_cred_val = calc_cred_cnt = calc_deb_val = calc_deb_cnt = entry_seq = 0

    for idx, ln in enumerate(lines, 1):
        if len(ln) != 1464:
            structural_errors.append(f"CPA005_RECORD_LEN_ERROR_LINE_{idx}: len={len(ln)}")
            continue
        rtype = ln[0]
        if saw_z and (True):
            structural_errors.append(f"RECORD_AFTER_TRAILER_LINE_{idx}")
        if rtype == "A":
            if saw_a or idx != 1:
                structural_errors.append("MISPLACED_HEADER")
            saw_a = True
            file_creation_num = ln[20:24].strip() or "0001"
            c_field = ln[49:52].strip()
            if c_field in ("CAD", "USD"):
                ccy = c_field
        elif rtype in ("C", "D"):
            direction = "CREDIT" if rtype == "C" else "DEBIT"
            for seg_i in range(6):
                seg = ln[24 + seg_i * 240 : 24 + (seg_i + 1) * 240]
                if not seg.strip():
                    continue
                tx_type, amt_str, due_date = seg[0:3].strip(), seg[3:13], seg[13:19].strip()
                inst_id, acct_no = seg[19:28].strip(), seg[28:40].strip()
                payee_name, cross_ref = seg[80:110].strip(), seg[150:169].strip()
                if not valid_ca_institution_id(inst_id):
                    structural_errors.append(f"CPA005_INVALID_INST_ID_LINE_{idx}_SEG_{seg_i+1}: {inst_id}")
                amt_cents = int(amt_str) if amt_str.isdigit() else 0
                if not amt_str.isdigit():
                    structural_errors.append(f"CPA005_INVALID_AMOUNT_LINE_{idx}_SEG_{seg_i+1}")
                if direction == "CREDIT":
                    calc_cred_val += amt_cents
                    calc_cred_cnt += 1
                else:
                    calc_deb_val += amt_cents
                    calc_deb_cnt += 1
                entry_seq += 1
                entries.append(PaymentEntry(
                    rail="CA_CPA005", batch_id=file_creation_num, entry_index=entry_seq,
                    sec_or_scheme=f"CPA005:{tx_type}", entry_description=cross_ref,
                    direction=direction, payee_id=cross_ref, payee_name=payee_name,
                    bank_id=inst_id, account_id=acct_no, amount_minor=amt_cents,
                    currency=ccy, effective_date=due_date, trace_or_e2e_id=cross_ref,
                ))
        elif rtype == "Z":
            saw_z = True
            z_deb_val = int(ln[24:38]) if ln[24:38].isdigit() else -1
            z_deb_cnt = int(ln[38:46]) if ln[38:46].isdigit() else -1
            z_cred_val = int(ln[46:60]) if ln[46:60].isdigit() else -1
            z_cred_cnt = int(ln[60:68]) if ln[60:68].isdigit() else -1
            if z_deb_val != calc_deb_val or z_deb_cnt != calc_deb_cnt:
                structural_errors.append("CPA005_Z_DEBIT_MISMATCH")
            if z_cred_val != calc_cred_val or z_cred_cnt != calc_cred_cnt:
                structural_errors.append("CPA005_Z_CREDIT_MISMATCH")

        else:
            structural_errors.append(f"UNKNOWN_RECORD_TYPE_LINE_{idx}")

    if not saw_a:
        structural_errors.append("CPA005_MISSING_HEADER_A")
    if not saw_z:
        structural_errors.append("CPA005_MISSING_TRAILER_Z")
    return ParsedPaymentFile("CA_CPA005", file_hash, entries, structural_errors, [])
