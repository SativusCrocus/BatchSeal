"""Multi-rail parser registry and format auto-detection."""

from typing import Callable, Dict

from batchseal.models import ParsedPaymentFile
from batchseal.parsers.au_aba import parse_au_aba
from batchseal.parsers.bacs_std18 import parse_uk_bacs_std18
from batchseal.parsers.ca_cpa005 import parse_ca_cpa005
from batchseal.parsers.checksums import (
    SYNTHETIC_UK_MODULUS_TABLE,
    levenshtein,
    load_valacdos_table,
    name_skeleton,
    uk_modulus_check,
    valid_aba_routing,
    valid_au_bsb,
    valid_ca_institution_id,
    valid_iban,
)
from batchseal.parsers.nacha import parse_nacha
from batchseal.parsers.pain001 import parse_iso20022_pain001

PARSERS: Dict[str, Callable[..., ParsedPaymentFile]] = {
    "NACHA": parse_nacha,
    "ISO20022_PAIN001": parse_iso20022_pain001,
    "UK_BACS_STD18": parse_uk_bacs_std18,
    "AU_ABA": parse_au_aba,
    "CA_CPA005": parse_ca_cpa005,
}


def auto_detect_rail(raw_bytes: bytes) -> str:
    """Detect the payment rail from file header bytes."""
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
    return "NACHA"


__all__ = [
    "PARSERS",
    "SYNTHETIC_UK_MODULUS_TABLE",
    "auto_detect_rail",
    "levenshtein",
    "load_valacdos_table",
    "name_skeleton",
    "parse_au_aba",
    "parse_ca_cpa005",
    "parse_iso20022_pain001",
    "parse_nacha",
    "parse_uk_bacs_std18",
    "uk_modulus_check",
    "valid_aba_routing",
    "valid_au_bsb",
    "valid_ca_institution_id",
    "valid_iban",
]
