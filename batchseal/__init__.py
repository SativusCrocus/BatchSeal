"""BatchSeal — Local-First Cryptographic Pre-Flight Gate for Outbound Payment Batches."""
__version__ = "0.5.0rc1"

from batchseal.audit import (
    export_annual_compliance_pack, issue_audit_certificate,
    render_certificate_html, verify_audit_certificate, verify_compliance_pack,
)
from batchseal.crypto import (
    blind_account, canonical_json, create_proposal, generate_keypair,
    load_encrypted_key, mask_account, save_encrypted_key, sha256_hex,
    sign_payload, verify_proposal, verify_signature,
)
from batchseal.desktop import LOCAL_UI_HTML, create_local_server
from batchseal.engine import PayeeLockfile, run_batchseal_preflight
from batchseal.licensing import check_local_entitlement, issue_offline_grace_token, start_local_trial
from batchseal.models import Finding, ParsedPaymentFile, PaymentEntry, PreFlightReport
from batchseal.parsers import (
    PARSERS, SYNTHETIC_UK_MODULUS_TABLE, auto_detect_rail, load_valacdos_table,
    parse_au_aba, parse_ca_cpa005, parse_iso20022_pain001, parse_nacha,
    parse_uk_bacs_std18, uk_modulus_check,
)
