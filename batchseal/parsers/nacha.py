"""Strict 94-character US ANSI/Nacha ACH parser with March 20, 2026 descriptor linter."""
from __future__ import annotations

import datetime
from typing import List

from batchseal.crypto.primitives import sha256_hex
from batchseal.models import ParsedPaymentFile, PaymentEntry
from batchseal.parsers.checksums import valid_aba_routing


def parse_nacha(raw_bytes: bytes, **_) -> ParsedPaymentFile:
    file_hash = sha256_hex(raw_bytes)
    structural_errors: List[str] = []
    rail_warnings: List[str] = []
    entries: List[PaymentEntry] = []

    try:
        text = raw_bytes.decode("ascii")
    except UnicodeDecodeError:
        return ParsedPaymentFile("NACHA", file_hash, [], ["NON_ASCII_ENCODING_IN_NACHA_FILE"], [])

    lines = [ln for ln in text.splitlines() if ln != ""]
    if not lines:
        return ParsedPaymentFile("NACHA", file_hash, [], ["EMPTY_NACHA_FILE"], [])

    if len(lines) % 10 != 0:
        structural_errors.append(f"BLOCKING_FACTOR_ERROR: line count {len(lines)} not multiple of 10")
    for idx, ln in enumerate(lines, 1):
        if len(ln) != 94:
            structural_errors.append(f"RECORD_LENGTH_ERROR: line {idx} has {len(ln)} chars (expected 94)")
    if not lines[0].startswith("1"):
        structural_errors.append("MISSING_FILE_HEADER_TYPE_1")

    current_batch = None
    batch_entry_count = batch_routing_sum = batch_debit_cents = batch_credit_cents = 0
    file_batch_count = file_entry_addenda_count = file_routing_sum = file_debit_cents = file_credit_cents = 0
    saw_file_control = False
    entry_seq = 0

    for idx, ln in enumerate(lines, 1):
        if len(ln) != 94:
            continue
        rtype = ln[0]
        if saw_file_control and (rtype != "9" or ln != "9" * 94):
            structural_errors.append(f"RECORD_AFTER_TRAILER_LINE_{idx}")
        if rtype == "9" and ln == "9" * 94:
            continue
        elif rtype == "1":
            if idx != 1:
                structural_errors.append("DUPLICATE_FILE_HEADER")
            continue
        elif rtype == "5":
            if current_batch is not None:
                structural_errors.append("UNCLOSED_BATCH")
            sec, desc, eff = ln[50:53].strip(), ln[53:63].strip(), ln[69:75].strip()
            try:
                eff_iso = datetime.datetime.strptime(eff, "%y%m%d").strftime("%Y-%m-%d")
            except ValueError:
                eff_iso = eff
                structural_errors.append(f"INVALID_EFFECTIVE_DATE_LINE_{idx}: {eff}")
            current_batch = {
                "batch_num": ln[87:94].strip(),
                "sec": sec,
                "desc": desc,
                "eff_iso": eff_iso,
                "has_payroll_hint": any(k in desc.upper() for k in ("PAY", "SAL", "WAGE", "DIR DEP")),
            }
            batch_entry_count = batch_routing_sum = batch_debit_cents = batch_credit_cents = 0
            file_batch_count += 1
        elif rtype == "6":
            if current_batch is None:
                structural_errors.append(f"ENTRY_OUTSIDE_BATCH_LINE_{idx}")
                continue
            tx_code = ln[1:3]
            rdfi_8 = ln[3:11]
            routing_9 = rdfi_8 + ln[11:12]
            acct, amt_str = ln[12:29].strip(), ln[29:39]
            indiv_id, indiv_name, trace = ln[39:54].strip(), ln[54:76].strip(), ln[79:94].strip()

            if not valid_aba_routing(routing_9):
                structural_errors.append(f"INVALID_ABA_ROUTING_LINE_{idx}: {routing_9}")
            try:
                amt_cents = int(amt_str)
            except ValueError:
                structural_errors.append(f"INVALID_AMOUNT_LINE_{idx}: {amt_str}")
                amt_cents = 0

            if tx_code in ("22", "32", "23", "33"):
                direction = "CREDIT"
                batch_credit_cents += amt_cents
                file_credit_cents += amt_cents
            elif tx_code in ("27", "37", "28", "38"):
                direction = "DEBIT"
                batch_debit_cents += amt_cents
                file_debit_cents += amt_cents
            else:
                direction = "UNKNOWN"
                structural_errors.append(f"UNKNOWN_TX_CODE_LINE_{idx}: {tx_code}")

            if rdfi_8.isdigit():
                batch_routing_sum += int(rdfi_8)
                file_routing_sum += int(rdfi_8)

            batch_entry_count += 1
            file_entry_addenda_count += 1
            entry_seq += 1

            entries.append(PaymentEntry(
                rail="NACHA", batch_id=current_batch["batch_num"], entry_index=entry_seq,
                sec_or_scheme=current_batch["sec"], entry_description=current_batch["desc"],
                direction=direction, payee_id=indiv_id, payee_name=indiv_name,
                bank_id=routing_9, account_id=acct, amount_minor=amt_cents,
                currency="USD", effective_date=current_batch["eff_iso"], trace_or_e2e_id=trace,
            ))
        elif rtype == "7":
            batch_entry_count += 1
            file_entry_addenda_count += 1
        elif rtype == "8":
            if current_batch is None:
                structural_errors.append(f"BATCH_CONTROL_WITHOUT_HEADER_LINE_{idx}")
                continue
            ctrl_count = int(ln[4:10]) if ln[4:10].isdigit() else -1
            ctrl_hash = int(ln[10:20]) if ln[10:20].isdigit() else -1
            ctrl_deb = int(ln[20:32]) if ln[20:32].isdigit() else -1
            ctrl_cred = int(ln[32:44]) if ln[32:44].isdigit() else -1
            if ctrl_count != batch_entry_count:
                structural_errors.append(f"BATCH_{current_batch['batch_num']}_COUNT_MISMATCH")
            if ctrl_hash != (batch_routing_sum % 10_000_000_000):
                structural_errors.append(f"BATCH_{current_batch['batch_num']}_HASH_MISMATCH")
            if ctrl_deb != batch_debit_cents or ctrl_cred != batch_credit_cents:
                structural_errors.append(f"BATCH_{current_batch['batch_num']}_TOTAL_MISMATCH")

            sec, desc_u = current_batch["sec"], current_batch["desc"].upper()
            if sec == "PPD" and batch_credit_cents > 0 and current_batch["has_payroll_hint"] and not desc_u.startswith("PAYROLL"):
                rail_warnings.append(
                    f"NACHA_2026_DESC_VIOLATION: Batch {current_batch['batch_num']} (PPD credit) "
                    f"uses '{current_batch['desc']}' instead of mandatory 'PAYROLL' prefix."
                )
            if sec == "WEB" and batch_debit_cents > 0 and not desc_u.startswith("PURCHASE"):
                rail_warnings.append(
                    f"NACHA_2026_DESC_VIOLATION: Batch {current_batch['batch_num']} (WEB debit) "
                    f"uses '{current_batch['desc']}' instead of mandatory 'PURCHASE' prefix."
                )
            current_batch = None
        elif rtype == "9":
            saw_file_control = True
            f_batches = int(ln[1:7]) if ln[1:7].isdigit() else -1
            f_blocks = int(ln[7:13]) if ln[7:13].isdigit() else -1
            f_entries = int(ln[13:21]) if ln[13:21].isdigit() else -1
            f_hash = int(ln[21:31]) if ln[21:31].isdigit() else -1
            f_deb = int(ln[31:43]) if ln[31:43].isdigit() else -1
            f_cred = int(ln[43:55]) if ln[43:55].isdigit() else -1
            if f_batches != file_batch_count:
                structural_errors.append("FILE_BATCH_COUNT_MISMATCH")
            if f_blocks != (len(lines) // 10):
                structural_errors.append("FILE_BLOCK_COUNT_MISMATCH")
            if f_entries != file_entry_addenda_count:
                structural_errors.append("FILE_ENTRY_COUNT_MISMATCH")
            if f_hash != (file_routing_sum % 10_000_000_000):
                structural_errors.append("FILE_ENTRY_HASH_MISMATCH")
            if f_deb != file_debit_cents or f_cred != file_credit_cents:
                structural_errors.append("FILE_TOTAL_AMOUNT_MISMATCH")

        else:
            structural_errors.append(f"UNKNOWN_RECORD_TYPE_LINE_{idx}")

    if current_batch is not None:
        structural_errors.append("MISSING_BATCH_CONTROL")
    if not saw_file_control:
        structural_errors.append("MISSING_FILE_CONTROL_TYPE_9")

    return ParsedPaymentFile("NACHA", file_hash, entries, structural_errors, rail_warnings)
