"""One-click self-contained Annual Compliance Pack exporter & offline verifier (Nacha 2.2.4 / Cyber-Insurance)."""
from __future__ import annotations

import datetime
import html
import json
import io
from pathlib import Path
from typing import Dict, List, Optional, Tuple
import zipfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from batchseal.audit.certificate import render_certificate_html, verify_audit_certificate
from batchseal.crypto.primitives import public_key_b64, sha256_hex, sign_payload, verify_signature
from batchseal.engine.lockfile import PayeeLockfile
from batchseal.storage import atomic_bytes, read_bytes


def _render_compliance_summary_html(manifest: dict, sig_b64: str) -> str:
    stats = manifest["summary"]
    rows = "\n".join(
        f"<tr><td>{html.escape(c['filename'])}</td><td>{html.escape(c['issued_at_utc'])}</td>"
        f"<td>{html.escape(c['rail'])}</td><td><strong>{html.escape(c['decision'])}</strong></td>"
        f"<td>{c['entry_count']}</td><td><code>{html.escape(c['payment_file_sha256'][:16])}...</code></td></tr>"
        for c in manifest["certificates"]
    ) or '<tr><td colspan="6">No batch certificates archived in this period.</td></tr>'
    return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>BatchSeal Annual Compliance Pack — {html.escape(manifest['org_name'])}</title>
<style>body{{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;max-width:860px;margin:40px auto;color:#0f172a;line-height:1.55;padding:0 24px}}.kpis{{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;border-top:2px solid #0f172a;border-bottom:1px solid #cbd5e1;padding:16px 0;margin:20px 0}}.kpi-val{{font-size:24px;font-weight:700;color:#0e4f4b}}.kpi-lbl{{font-size:12px;color:#475569}}table{{width:100%;border-collapse:collapse;font-size:13.5px}}th,td{{text-align:left;padding:9px 10px;border-bottom:1px solid #cbd5e1}}th{{border-bottom:2px solid #0f172a}}code{{font-family:ui-monospace,monospace;font-size:12px;word-break:break-all}}.note{{margin-top:28px;font-size:12px;color:#475569;border-top:1px solid #cbd5e1;padding-top:12px}}</style>
</head>
<body>
<h1>BatchSeal Annual Compliance Pack</h1>
<p>{html.escape(manifest['org_name'])} &middot; Period: {html.escape(manifest['audit_period'])} &middot; Generated: {html.escape(manifest['generated_at_utc'])}</p>
<div class="kpis">
<div><div class="kpi-val">{stats['certificate_count']}</div><div class="kpi-lbl">Batches Certified</div></div>
<div><div class="kpi-val">{stats['lockfile_event_count']}</div><div class="kpi-lbl">Dual-Signed Events</div></div>
<div><div class="kpi-val">{stats['blocked_or_held_count']}</div><div class="kpi-lbl">Blocked / Held</div></div>
<div><div class="kpi-val">{'VALID' if stats['lockfile_chain_valid'] else 'BROKEN'}</div><div class="kpi-lbl">Chain Integrity</div></div>
</div>
<table><thead><tr><th>Certificate</th><th>Issued (UTC)</th><th>Rail</th><th>Decision</th><th>Entries</th><th>File SHA-256</th></tr></thead><tbody>{rows}</tbody></table>
<p><strong>Lockfile Head Hash:</strong> <code>{html.escape(manifest['lockfile_head_hash'])}</code></p>
<p><strong>Approver Public Key:</strong> <code>{html.escape(manifest['approver_pubkey'])}</code></p>
<p><strong>Manifest Signature:</strong> <code>{html.escape(sig_b64)}</code></p>
<p class="note">Zero raw bank accounts appear in this pack. Verify offline via <code>batchseal verify-pack</code>.</p>
</body></html>"""


def export_annual_compliance_pack(
    *, lockfile_path: Path, certs_dir: Optional[Path], out_zip_path: Path,
    approver_priv: Ed25519PrivateKey, approver_name: str,
    audit_period: str = "FY2026", generated_at_utc: Optional[str] = None,
) -> dict:
    lockfile_bytes = read_bytes(lockfile_path)
    lf = PayeeLockfile.from_dict(json.loads(lockfile_bytes.decode("utf-8")), b"")
    chain_ok, chain_errs = lf.verify_integrity()
    if not chain_ok:
        raise ValueError(f"Lockfile integrity failed: {chain_errs}")

    ts = generated_at_utc or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    approver_pub = public_key_b64(approver_priv)
    history = lf.approver_history()
    if approver_pub != lf.current_keys()[1]:
        raise ValueError("PACK_SIGNER_NOT_ACTIVE_APPROVER")
    cert_entries: List[dict] = []
    file_hashes: Dict[str, str] = {"payees.lock.json": sha256_hex(lockfile_bytes)}
    staged_files: Dict[str, bytes] = {"payees.lock.json": lockfile_bytes}
    blocked_or_held = 0

    if certs_dir and certs_dir.exists():
        for cert_file in sorted(certs_dir.glob("*.cert.json")):
            raw_cert = read_bytes(cert_file)
            cert_doc = json.loads(raw_cert.decode("utf-8"))
            cert_head = cert_doc.get("certificate", {}).get("lockfile_head_hash")
            if cert_head not in history:
                raise ValueError("CERTIFICATE_REGISTRY_HEAD_UNKNOWN")
            ok_c, msg_c = verify_audit_certificate(cert_doc, trusted_approver_pubkey=history[cert_head])
            if not ok_c:
                raise ValueError(f"Certificate {cert_file.name} invalid: {msg_c}")
            c = cert_doc["certificate"]
            if c.get("decision") != "PASS":
                blocked_or_held += 1
            rel_json = f"certs/{cert_file.name}"
            rel_html = f"certs/{cert_file.stem}.html"
            html_bytes = render_certificate_html(cert_doc).encode("utf-8")
            staged_files[rel_json] = raw_cert
            staged_files[rel_html] = html_bytes
            file_hashes[rel_json] = sha256_hex(raw_cert)
            file_hashes[rel_html] = sha256_hex(html_bytes)
            cert_entries.append({
                "filename": cert_file.name, "issued_at_utc": c["issued_at_utc"],
                "rail": c["rail"], "decision": c["decision"],
                "entry_count": c["entry_count"], "payment_file_sha256": c["payment_file_sha256"],
            })

    manifest_payload = {
        "pack_schema": "batchseal.pack.v1",
        "org_name": lf.data["org_name"],
        "audit_period": audit_period,
        "generated_at_utc": ts,
        "lockfile_head_hash": lf.head_hash(),
        "approver_name": approver_name,
        "approver_pubkey": approver_pub,
        "summary": {
            "certificate_count": len(cert_entries),
            "lockfile_event_count": len(lf.data.get("events", [])),
            "blocked_or_held_count": blocked_or_held,
            "lockfile_chain_valid": chain_ok,
        },
        "certificates": cert_entries,
        "file_sha256": file_hashes,
    }
    sig_b64 = sign_payload(approver_priv, manifest_payload)
    manifest_doc = {"manifest": manifest_payload, "signature_ed25519": sig_b64}
    summary_html = _render_compliance_summary_html(manifest_payload, sig_b64).encode("utf-8")

    out_zip_path.parent.mkdir(parents=True, exist_ok=True)
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel_path, content in sorted(staged_files.items()):
            zf.writestr(rel_path, content)
        zf.writestr("COMPLIANCE_SUMMARY.html", summary_html)
        zf.writestr("PACK_MANIFEST.json", (json.dumps(manifest_doc, indent=2) + "\n").encode("utf-8"))
    atomic_bytes(out_zip_path, output.getvalue())
    return manifest_doc


def _verify_compliance_pack(zip_path: Path, *, trusted_checkpoint: Optional[dict] = None) -> Tuple[bool, List[str]]:
    errors: List[str] = []
    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > 3000 or sum(i.file_size for i in infos) > 32 * 1024 * 1024 or any(i.file_size > 8 * 1024 * 1024 for i in infos):
            return False, ["PACK_RESOURCE_LIMIT"]
        names = set(zf.namelist())
        if len(names) != len(zf.namelist()):
            return False, ["DUPLICATE_PACK_MEMBERS"]
        if "PACK_MANIFEST.json" not in names or "payees.lock.json" not in names:
            return False, ["MISSING_REQUIRED_PACK_FILES"]
        manifest_doc = json.loads(zf.read("PACK_MANIFEST.json").decode("utf-8"))
        manifest = manifest_doc.get("manifest", {})
        sig = manifest_doc.get("signature_ed25519", "")
        covered = manifest.get("file_sha256", {})
        if "payees.lock.json" not in covered or names != set(covered) | {"PACK_MANIFEST.json", "COMPLIANCE_SUMMARY.html"}:
            return False, ["UNBOUND_PACK_MEMBERS"]
        if zf.read("COMPLIANCE_SUMMARY.html") != _render_compliance_summary_html(manifest, sig).encode("utf-8"):
            return False, ["SUMMARY_MISMATCH"]
        if manifest.get("pack_schema") != "batchseal.pack.v1":
            errors.append("UNSUPPORTED_PACK_SCHEMA")
        if not verify_signature(manifest.get("approver_pubkey", ""), manifest, sig):
            errors.append("INVALID_PACK_MANIFEST_SIGNATURE")
        for rel_path, expected_hash in manifest.get("file_sha256", {}).items():
            if rel_path not in names:
                errors.append(f"MISSING_ARCHIVED_FILE: {rel_path}")
                continue
            if sha256_hex(zf.read(rel_path)) != expected_hash:
                errors.append(f"FILE_HASH_MISMATCH: {rel_path}")
        lf = PayeeLockfile.from_dict(json.loads(zf.read("payees.lock.json").decode("utf-8")), b"")
        ok_lf, lf_errs = lf.verify_integrity()
        if not ok_lf:
            errors.extend(lf_errs)
        if not ok_lf:
            return False, errors
        if trusted_checkpoint is not None and not lf.verify_checkpoint(trusted_checkpoint):
            errors.append("TRUST_CHECKPOINT_MISMATCH")
        if manifest.get("approver_pubkey") != lf.current_keys()[1]:
            errors.append("PACK_SIGNER_NOT_ACTIVE_APPROVER")
        history = lf.approver_history()
        if lf.head_hash() != manifest.get("lockfile_head_hash"):
            errors.append("LOCKFILE_HEAD_HASH_MISMATCH")
        for rel_path in names:
            if rel_path.startswith("certs/") and rel_path.endswith(".cert.json"):
                cert_doc = json.loads(zf.read(rel_path).decode("utf-8"))
                cert_head = cert_doc.get("certificate", {}).get("lockfile_head_hash")
                if cert_head not in history or rel_path not in manifest.get("file_sha256", {}):
                    errors.append(f"CERT_UNBOUND_{rel_path}")
                    continue
                ok_c, msg_c = verify_audit_certificate(cert_doc, trusted_approver_pubkey=history[cert_head])
                if not ok_c:
                    errors.append(f"CERT_INVALID_{rel_path}: {msg_c}")
    return (len(errors) == 0), errors


def verify_compliance_pack(zip_path, *, trusted_checkpoint=None):
    try:
        # Bound compressed input as well as advertised expanded lengths.
        return _verify_compliance_pack(io.BytesIO(read_bytes(zip_path, 32 * 1024 * 1024)),
                                       trusted_checkpoint=trusted_checkpoint)
    except (ValueError, TypeError, KeyError, AttributeError, OSError, zipfile.BadZipFile, RecursionError):
        return False, ["MALFORMED_OR_UNREADABLE_PACK"]
