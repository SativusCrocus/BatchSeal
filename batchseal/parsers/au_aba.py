"""Australia Direct Entry ABA/Cemtext parser (120-byte ASCII CRLF Type 0/1/7)."""
from __future__ import annotations

from typing import List

from batchseal.crypto.primitives import sha256_hex
from batchseal.models import ParsedPaymentFile, PaymentEntry
from batchseal.parsers.checksums import valid_au_bsb


def parse_au_aba(raw_bytes: bytes, **_) -> ParsedPaymentFile:
    file_hash = sha256_hex(raw_bytes)
    structural_errors: List[str] = []
    entries: List[PaymentEntry] = []

    try:
        text = raw_bytes.decode("ascii")
    except UnicodeDecodeError:
        return ParsedPaymentFile("AU_ABA", file_hash, [], ["NON_ASCII_IN_AU_ABA"], [])

    lines = [ln for ln in text.splitlines() if ln != ""]
    if not lines:
        return ParsedPaymentFile("AU_ABA", file_hash, [], ["EMPTY_AU_ABA_FILE"], [])

    saw_hdr = saw_trl = False
    batch_desc, eff_date = "ABA", ""
    calc_cred = calc_deb = calc_cnt = entry_seq = 0

    for idx, ln in enumerate(lines, 1):
        if len(ln) != 120:
            structural_errors.append(f"AU_ABA_RECORD_LEN_ERROR_LINE_{idx}: len={len(ln)}")
            continue
        rtype = ln[0]
        if saw_trl and (True):
            structural_errors.append(f"RECORD_AFTER_TRAILER_LINE_{idx}")
        if rtype == "0":
            if saw_hdr or idx != 1:
                structural_errors.append("MISPLACED_HEADER")
            saw_hdr = True
            batch_desc = ln[62:74].strip() or "ABA"
            eff_date = ln[74:80].strip()
        elif rtype == "1":
            bsb, acct, tx_code, amt_str = ln[1:8], ln[8:17].strip(), ln[18:20], ln[20:30]
            title, lodgement_ref = ln[30:62].strip(), ln[62:80].strip()
            trace_bsb, trace_acct = ln[80:87], ln[87:96].strip()
            if not valid_au_bsb(bsb):
                structural_errors.append(f"AU_ABA_INVALID_BSB_LINE_{idx}: {bsb}")
            amt_cents = int(amt_str) if amt_str.isdigit() else 0
            if not amt_str.isdigit():
                structural_errors.append(f"AU_ABA_INVALID_AMOUNT_LINE_{idx}")
            calc_cnt += 1
            if tx_code == "13":
                direction = "DEBIT"
                calc_deb += amt_cents
                if bsb == trace_bsb and acct == trace_acct:
                    continue
            elif tx_code in ("50", "51", "52", "53", "54", "55", "56", "57"):
                direction = "CREDIT"
                calc_cred += amt_cents
            else:
                structural_errors.append(f"AU_ABA_UNKNOWN_TX_CODE_LINE_{idx}: {tx_code}")
                continue
            entry_seq += 1
            entries.append(PaymentEntry(
                rail="AU_ABA", batch_id=batch_desc, entry_index=entry_seq,
                sec_or_scheme=f"ABA:{tx_code}", entry_description=lodgement_ref,
                direction=direction, payee_id=lodgement_ref, payee_name=title,
                bank_id=bsb, account_id=acct, amount_minor=amt_cents,
                currency="AUD", effective_date=eff_date, trace_or_e2e_id=lodgement_ref,
            ))
        elif rtype == "7":
            saw_trl = True
            if ln[1:8] != "999-999":
                structural_errors.append("AU_ABA_TRAILER_MISSING_999_999")
            trl_net = int(ln[20:30]) if ln[20:30].isdigit() else -1
            trl_cred = int(ln[30:40]) if ln[30:40].isdigit() else -1
            trl_deb = int(ln[40:50]) if ln[40:50].isdigit() else -1
            trl_cnt = int(ln[74:80]) if ln[74:80].isdigit() else -1
            if trl_cred != calc_cred:
                structural_errors.append("AU_ABA_CREDIT_TOTAL_MISMATCH")
            if trl_deb != calc_deb:
                structural_errors.append("AU_ABA_DEBIT_TOTAL_MISMATCH")
            if trl_net != abs(calc_cred - calc_deb):
                structural_errors.append("AU_ABA_NET_TOTAL_MISMATCH")
            if trl_cnt != calc_cnt:
                structural_errors.append("AU_ABA_COUNT_MISMATCH")

        else:
            structural_errors.append(f"UNKNOWN_RECORD_TYPE_LINE_{idx}")

    if not saw_hdr:
        structural_errors.append("AU_ABA_MISSING_TYPE_0_HEADER")
    if not saw_trl:
        structural_errors.append("AU_ABA_MISSING_TYPE_7_TRAILER")
    return ParsedPaymentFile("AU_ABA", file_hash, entries, structural_errors, [])
