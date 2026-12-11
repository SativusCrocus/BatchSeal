"""Ed25519-signed batchseal.cert.v1 audit certificate emitter, offline verifier, and HTML receipt."""
from __future__ import annotations

import datetime
import html
from typing import Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from batchseal.crypto.primitives import public_key_b64, sha256_hex, sign_payload, verify_signature
from batchseal.models import PreFlightReport


def issue_audit_certificate(
    report: PreFlightReport,
    approver_priv: Ed25519PrivateKey,
    approver_pub_b64: str,
    approver_name: str,
    override_reason: Optional[str] = None,
    issued_at_utc: Optional[str] = None,
) -> dict:
    if public_key_b64(approver_priv) != approver_pub_b64:
        raise ValueError("APPROVER_KEY_MISMATCH")
    ts = issued_at_utc or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload = {
        "certificate_schema": "batchseal.cert.v1",
        "issued_at_utc": ts,
        "rail": report.rail,
        "payment_file_sha256": report.file_sha256,
        "lockfile_head_hash": report.lockfile_head_hash,
        "decision": report.decision,
        "trust_mode": report.trust_mode,
        "payment_authorisation": False,
        "entry_count": report.entry_count,
        "total_credit_cents": report.total_credit_minor,
        "total_debit_cents": report.total_debit_minor,
        "finding_rules": sorted({f.rule_id for f in report.findings}),
        "finding_count": len(report.findings),
        "approver_name": approver_name,
        "approver_pubkey": approver_pub_b64,
        "override_reason": override_reason,
    }
    return {"certificate": payload, "signature_ed25519": sign_payload(approver_priv, payload)}


def verify_audit_certificate(cert_doc: dict, payment_file_bytes: Optional[bytes] = None, *, trusted_approver_pubkey: Optional[str] = None, trusted_head_hash: Optional[str] = None) -> Tuple[bool, str]:
    if not isinstance(cert_doc, dict):
        return False, "MALFORMED_CERTIFICATE"
    payload = cert_doc.get("certificate")
    sig = cert_doc.get("signature_ed25519", "")
    if not isinstance(payload, dict) or not sig:
        return False, "MALFORMED_CERTIFICATE"
    if payload.get("certificate_schema") != "batchseal.cert.v1":
        return False, "UNSUPPORTED_CERTIFICATE_SCHEMA"
    if trusted_approver_pubkey is not None and payload.get("approver_pubkey") != trusted_approver_pubkey:
        return False, "UNTRUSTED_CERTIFICATE_SIGNER"
    if trusted_head_hash is not None and payload.get("lockfile_head_hash") != trusted_head_hash:
        return False, "UNTRUSTED_CERTIFICATE_HEAD"
    if not verify_signature(payload.get("approver_pubkey", ""), payload, sig):
        return False, "INVALID_ED25519_SIGNATURE"
    if payment_file_bytes is not None:
        actual_hash = sha256_hex(payment_file_bytes)
        if actual_hash != payload.get("payment_file_sha256"):
            return False, f"PAYMENT_FILE_HASH_MISMATCH (expected={payload.get('payment_file_sha256')}, actual={actual_hash})"
    return True, "VALID_CERTIFICATE"


def render_certificate_html(cert_doc: dict) -> str:
    c = cert_doc["certificate"]
    sig = cert_doc["signature_ed25519"]
    rules = ", ".join(c["finding_rules"]) if c["finding_rules"] else "NONE"
    return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>BatchSeal Pre-Flight Audit Certificate</title>
<style>body{{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;max-width:760px;margin:40px auto;color:#0f172a;line-height:1.5;padding:0 24px}}table{{width:100%;border-collapse:collapse;margin:16px 0;font-size:14px}}th,td{{text-align:left;padding:10px 12px;border-bottom:1px solid #cbd5e1;vertical-align:top}}th{{width:32%;color:#334155}}code{{font-family:ui-monospace,monospace;font-size:12px;word-break:break-all}}.note{{margin-top:24px;font-size:12px;color:#475569;border-top:1px solid #cbd5e1;padding-top:12px}}</style>
</head>
<body>
<h1>BatchSeal Cryptographic Pre-Flight Certificate</h1>
<p>Schema: {html.escape(c['certificate_schema'])} &middot; Issued: {html.escape(c['issued_at_utc'])}</p>
<table>
<tr><th>Decision</th><td><strong>{html.escape(c['decision'])}</strong></td></tr>
<tr><th>Trust context</th><td>{html.escape(c.get("trust_mode", "LEGACY_UNPINNED"))}; not payment authorisation</td></tr>
<tr><th>Payment Rail</th><td>{html.escape(c['rail'])}</td></tr>
<tr><th>Entry Count</th><td>{c['entry_count']}</td></tr>
<tr><th>Total Credits (minor units)</th><td>{c['total_credit_cents']:,}</td></tr>
<tr><th>Total Debits (minor units)</th><td>{c['total_debit_cents']:,}</td></tr>
<tr><th>Triggered Rules</th><td>{html.escape(rules)}</td></tr>
<tr><th>Payment File SHA-256</th><td><code>{html.escape(c['payment_file_sha256'])}</code></td></tr>
<tr><th>Lockfile Head Hash</th><td><code>{html.escape(c['lockfile_head_hash'])}</code></td></tr>
<tr><th>Approver</th><td>{html.escape(c['approver_name'])}</td></tr>
<tr><th>Approver Public Key</th><td><code>{html.escape(c['approver_pubkey'])}</code></td></tr>
<tr><th>Ed25519 Signature</th><td><code>{html.escape(sig)}</code></td></tr>
</table>
<p class="note">Zero raw bank account numbers are stored in this certificate. Verify offline via <code>batchseal verify-cert</code>. This is technical evidence, not payment authorisation, a completeness guarantee or regulatory certification.</p>
</body></html>"""
