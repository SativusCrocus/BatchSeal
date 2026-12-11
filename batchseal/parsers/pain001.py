"""XXE-hardened dual-mode ISO 20022 pain.001 parser (EU IBAN + UK non-IBAN GBDSC)."""
from __future__ import annotations

import re
from decimal import Decimal, InvalidOperation
from typing import List, Optional, Tuple

import defusedxml.ElementTree as DefusedET
from defusedxml.common import DefusedXmlException

from batchseal.crypto.primitives import sha256_hex
from batchseal.models import ParsedPaymentFile, PaymentEntry
from batchseal.parsers.checksums import SYNTHETIC_UK_MODULUS_TABLE, uk_modulus_check, valid_iban


def _minor_units(text):
    if not isinstance(text, str) or not re.fullmatch(r"[0-9]{1,15}(?:\.[0-9]{1,2})?", text.strip()):
        raise ValueError("INVALID_EXACT_AMOUNT")
    value = int(Decimal(text.strip()) * 100)
    if value <= 0:
        raise ValueError("NONPOSITIVE_AMOUNT")
    return value


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def _find_child(elem, local_name: str):
    for child in elem:
        if _strip_ns(child.tag) == local_name:
            return child
    return None


def _find_children(elem, local_name: str):
    return [child for child in elem if _strip_ns(child.tag) == local_name]


def _find_path(elem, *path: str):
    cur = elem
    for p in path:
        if cur is None:
            return None
        cur = _find_child(cur, p)
    return cur


def extract_pain001_creditor_account(
    tx, seq: int, uk_modulus_table, structural_errors: List[str]
) -> Tuple[str, str]:
    iban_el = _find_path(tx, "CdtrAcct", "Id", "IBAN")
    othr_acct_el = _find_path(tx, "CdtrAcct", "Id", "Othr", "Id")
    clr_sys_cd_el = _find_path(tx, "CdtrAgt", "FinInstnId", "ClrSysMmbId", "ClrSysId", "Cd")
    mmb_id_el = _find_path(tx, "CdtrAgt", "FinInstnId", "ClrSysMmbId", "MmbId")
    bic_el = _find_path(tx, "CdtrAgt", "FinInstnId", "BICFI")
    if bic_el is None:
        bic_el = _find_path(tx, "CdtrAgt", "FinInstnId", "BIC")

    if iban_el is not None and iban_el.text and iban_el.text.strip():
        acct = iban_el.text.strip()
        bank = bic_el.text.strip() if (bic_el is not None and bic_el.text) else "SEPA"
        if not valid_iban(acct):
            structural_errors.append(f"INVALID_IBAN_TX_{seq}")
        return bank, acct

    if othr_acct_el is not None and othr_acct_el.text and othr_acct_el.text.strip():
        acct = othr_acct_el.text.strip()
        clr_cd = clr_sys_cd_el.text.strip().upper() if (clr_sys_cd_el is not None and clr_sys_cd_el.text) else ""
        mmb_id = mmb_id_el.text.strip() if (mmb_id_el is not None and mmb_id_el.text) else ""
        bank = f"{clr_cd}:{mmb_id}" if (clr_cd and mmb_id) else (mmb_id or "DOMESTIC")
        if clr_cd == "GBDSC":
            ok_mod, mod_msg = uk_modulus_check(mmb_id, acct, uk_modulus_table)
            if not ok_mod:
                structural_errors.append(f"PAIN001_GBDSC_TX_{seq}_{mod_msg}")
        return bank, acct

    structural_errors.append(f"MISSING_CREDITOR_ACCOUNT_TX_{seq}")
    return "", ""


def parse_iso20022_pain001(
    raw_bytes: bytes,
    uk_modulus_table: Optional[List[Tuple[int, int, str, List[int]]]] = SYNTHETIC_UK_MODULUS_TABLE,
    **_,
) -> ParsedPaymentFile:
    file_hash = sha256_hex(raw_bytes)
    structural_errors: List[str] = []
    entries: List[PaymentEntry] = []

    try:
        root = DefusedET.fromstring(raw_bytes)
    except DefusedXmlException as e:
        return ParsedPaymentFile("ISO20022_PAIN001", file_hash, [], [f"XML_SECURITY_VIOLATION: {type(e).__name__}"], [])
    except Exception as e:
        return ParsedPaymentFile("ISO20022_PAIN001", file_hash, [], [f"XML_PARSE_ERROR: {e}"], [])

    initn = _find_child(root, "CstmrCdtTrfInitn")
    if initn is None:
        return ParsedPaymentFile("ISO20022_PAIN001", file_hash, [], ["MISSING_CstmrCdtTrfInitn"], [])

    grp_hdr = _find_child(initn, "GrpHdr")
    hdr_tx_count = hdr_ctrl_sum = None
    if grp_hdr is not None:
        nb_el, cs_el = _find_child(grp_hdr, "NbOfTxs"), _find_child(grp_hdr, "CtrlSum")
        if nb_el is not None and nb_el.text:
            try:
                hdr_tx_count = int(nb_el.text.strip())
            except ValueError:
                structural_errors.append("INVALID_GRPHDR_NBOFTXS")
        if cs_el is not None and cs_el.text:
            try:
                hdr_ctrl_sum = _minor_units(cs_el.text)
            except (InvalidOperation, ValueError, OverflowError):
                structural_errors.append("INVALID_GRPHDR_CTRLSUM")

    calc_tx_count = calc_sum_minor = seq = 0
    for pmt_inf in _find_children(initn, "PmtInf"):
        pmt_id_el = _find_child(pmt_inf, "PmtInfId")
        batch_id = pmt_id_el.text.strip() if (pmt_id_el is not None and pmt_id_el.text) else "BATCH"
        req_dt_el = _find_path(pmt_inf, "ReqdExctnDt", "Dt")
        if req_dt_el is None:
            req_dt_el = _find_child(pmt_inf, "ReqdExctnDt")
        eff_date = req_dt_el.text.strip() if (req_dt_el is not None and req_dt_el.text) else ""
        lcl_instrm = _find_path(pmt_inf, "PmtTpInf", "LclInstrm", "Cd")
        if lcl_instrm is None:
            lcl_instrm = _find_path(pmt_inf, "PmtTpInf", "LclInstrm", "Prtry")
        scheme = lcl_instrm.text.strip() if (lcl_instrm is not None and lcl_instrm.text) else "SCT"

        for tx in _find_children(pmt_inf, "CdtTrfTxInf"):
            seq += 1
            calc_tx_count += 1
            e2e_el = _find_path(tx, "PmtId", "EndToEndId")
            e2e = e2e_el.text.strip() if (e2e_el is not None and e2e_el.text) else f"E2E-{seq}"

            amt_el = _find_path(tx, "Amt", "InstdAmt")
            ccy = amt_el.attrib.get("Ccy", "EUR") if amt_el is not None else "EUR"
            try:
                amt_minor = _minor_units(amt_el.text)
            except Exception:
                structural_errors.append(f"INVALID_INSTDAMT_TX_{seq}")
                amt_minor = 0
            if ccy not in ("GBP", "EUR", "USD", "AUD", "CAD"):
                structural_errors.append(f"UNSUPPORTED_CURRENCY_EXPONENT_TX_{seq}")
            calc_sum_minor += amt_minor

            cdtr_nm_el = _find_path(tx, "Cdtr", "Nm")
            payee_name = cdtr_nm_el.text.strip() if (cdtr_nm_el is not None and cdtr_nm_el.text) else ""
            cdtr_id_el = _find_path(tx, "Cdtr", "Id", "OrgId", "Othr", "Id")
            payee_id = cdtr_id_el.text.strip() if (cdtr_id_el is not None and cdtr_id_el.text) else ""

            bank_id, acct_id = extract_pain001_creditor_account(tx, seq, uk_modulus_table, structural_errors)

            entries.append(PaymentEntry(
                rail="ISO20022_PAIN001", batch_id=batch_id, entry_index=seq,
                sec_or_scheme=scheme, entry_description=e2e, direction="CREDIT",
                payee_id=payee_id, payee_name=payee_name, bank_id=bank_id,
                account_id=acct_id, amount_minor=amt_minor, currency=ccy,
                effective_date=eff_date, trace_or_e2e_id=e2e,
            ))

    if hdr_tx_count is not None and hdr_tx_count != calc_tx_count:
        structural_errors.append(f"PAIN001_NBOFTXS_MISMATCH: hdr={hdr_tx_count} calc={calc_tx_count}")
    if hdr_ctrl_sum is not None and hdr_ctrl_sum != calc_sum_minor:
        structural_errors.append(f"PAIN001_CTRLSUM_MISMATCH: hdr={hdr_ctrl_sum} calc={calc_sum_minor}")

    return ParsedPaymentFile("ISO20022_PAIN001", file_hash, entries, structural_errors, [])
