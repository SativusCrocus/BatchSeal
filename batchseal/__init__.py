"""BatchSeal Core — Local-First Cryptographic Pre-Flight Gate for Outbound Payment Batches."""

__version__ = "0.1.0"

from batchseal.audit import issue_audit_certificate, render_certificate_html, verify_audit_certificate
from batchseal.crypto import (
    blind_account,
    canonical_json,
    create_proposal,
    generate_keypair,
    load_encrypted_key,
    mask_account,
    save_encrypted_key,
    sha256_hex,
    sign_payload,
    verify_proposal,
    verify_signature,
)
from batchseal.engine import PayeeLockfile, run_batchseal_preflight
from batchseal.models import Finding, ParsedPaymentFile, PaymentEntry, PreFlightReport
from batchseal.parsers import (
    PARSERS,
    SYNTHETIC_UK_MODULUS_TABLE,
    auto_detect_rail,
    load_valacdos_table,
    parse_au_aba,
    parse_ca_cpa005,
    parse_iso20022_pain001,
    parse_nacha,
    parse_uk_bacs_std18,
    uk_modulus_check,
)

__all__ = [
    "PARSERS",
    "SYNTHETIC_UK_MODULUS_TABLE",
    "Finding",
    "ParsedPaymentFile",
    "PayeeLockfile",
    "PaymentEntry",
    "PreFlightReport",
    "__version__",
    "auto_detect_rail",
    "blind_account",
    "canonical_json",
    "create_proposal",
    "generate_keypair",
    "issue_audit_certificate",
    "load_encrypted_key",
    "load_valacdos_table",
    "mask_account",
    "parse_au_aba",
    "parse_ca_cpa005",
    "parse_iso20022_pain001",
    "parse_nacha",
    "parse_uk_bacs_std18",
    "render_certificate_html",
    "run_batchseal_preflight",
    "save_encrypted_key",
    "sha256_hex",
    "sign_payload",
    "uk_modulus_check",
    "verify_audit_certificate",
    "verify_proposal",
    "verify_signature",
]
