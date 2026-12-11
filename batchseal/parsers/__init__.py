from batchseal.parsers.au_aba import parse_au_aba
from batchseal.parsers.bacs_std18 import parse_uk_bacs_std18
from batchseal.parsers.ca_cpa005 import parse_ca_cpa005
from batchseal.parsers.checksums import (
    SYNTHETIC_UK_MODULUS_TABLE, levenshtein, load_valacdos_table,
    name_skeleton, uk_modulus_check, valid_aba_routing, valid_au_bsb,
    valid_ca_institution_id, valid_iban,
)
from batchseal.parsers.nacha import parse_nacha
from batchseal.parsers.pain001 import parse_iso20022_pain001
from batchseal.parsers.uk_bank_csv import UK_BANK_CSV_PROFILES, make_uk_csv_parser, parse_uk_bank_csv

PARSERS = {
    "NACHA": parse_nacha,
    "ISO20022_PAIN001": parse_iso20022_pain001,
    "UK_BACS_STD18": parse_uk_bacs_std18,
    "AU_ABA": parse_au_aba,
    "CA_CPA005": parse_ca_cpa005,
    **{profile: make_uk_csv_parser(profile) for profile in UK_BANK_CSV_PROFILES},
}


def auto_detect_rail(raw_bytes: bytes) -> str:
    stripped = raw_bytes.lstrip()
    if stripped.startswith(b"<"):
        return "ISO20022_PAIN001"
    first_line = stripped.splitlines()[0] if stripped else b""
    if first_line.startswith(b"VOL1"):
        return "UK_BACS_STD18"
    if first_line.startswith(b"101") and len(first_line) == 94:
        return "NACHA"
    if first_line.startswith(b"0") and len(first_line) == 120:
        return "AU_ABA"
    if first_line.startswith(b"A") and len(first_line) == 1464:
        return "CA_CPA005"
    if b"," in first_line:
        return "UK_CSV_NATWEST_BANKLINE"
    return "NACHA"


MAX_PAYMENT_BYTES = 8 * 1024 * 1024
MAX_PAYMENT_ENTRIES = 10000


def _bounded_parser(rail, parser):
    def parse(raw_bytes, **kwargs):
        from batchseal.crypto.primitives import sha256_hex
        from batchseal.models import ParsedPaymentFile
        def failed(reason):
            return ParsedPaymentFile(rail, sha256_hex(raw_bytes), [], [reason], [])
        if len(raw_bytes) > MAX_PAYMENT_BYTES:
            return failed("PAYMENT_FILE_TOO_LARGE")
        try:
            result = parser(raw_bytes, **kwargs)
            if not result.entries:
                result.structural_errors.append("NO_PAYMENT_ENTRIES")
            if len(result.entries) > MAX_PAYMENT_ENTRIES:
                return failed("TOO_MANY_PAYMENT_ENTRIES")
            if len({e.currency for e in result.entries}) > 1:
                result.structural_errors.append("MIXED_CURRENCY_BATCH_REQUIRES_SEPARATE_VERIFICATION")
            for e in result.entries:
                if e.amount_minor <= 0 or e.amount_minor > 10**17:
                    result.structural_errors.append("INVALID_PAYMENT_AMOUNT")
                if not e.payee_name or any(len(v) > 256 for v in
                        (e.payee_name, e.payee_id, e.bank_id, e.account_id)):
                    return failed("INVALID_PAYMENT_IDENTITY")
            return result
        except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
            return failed("MALFORMED_PAYMENT_FILE")
    return parse


PARSERS = {rail: _bounded_parser(rail, parser) for rail, parser in PARSERS.items()}
