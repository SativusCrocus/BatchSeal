"""Command-line interface for BatchSeal Core (Apache-2.0, 100% local execution)."""

import argparse
import datetime
import json
import os
from pathlib import Path
import sys

from batchseal.audit.certificate import (
    issue_audit_certificate,
    render_certificate_html,
    verify_audit_certificate,
)
from batchseal.crypto.keystore import load_encrypted_key, save_encrypted_key
from batchseal.crypto.primitives import generate_keypair, mask_account
from batchseal.engine.lockfile import PayeeLockfile
from batchseal.engine.preflight import run_batchseal_preflight
from batchseal.parsers import PARSERS, auto_detect_rail, load_valacdos_table


def _load_modulus(valacdos_path: str | None):
    if not valacdos_path:
        return None
    return load_valacdos_table(Path(valacdos_path))


def cmd_inspect(args: argparse.Namespace) -> int:
    raw = Path(args.file).read_bytes()
    rail = args.rail or auto_detect_rail(raw)
    parsed = PARSERS[rail](raw, uk_modulus_table=_load_modulus(args.valacdos))
    total_cred = sum(e.amount_minor for e in parsed.entries if e.direction == "CREDIT")
    total_deb = sum(e.amount_minor for e in parsed.entries if e.direction == "DEBIT")
    summary = {
        "rail": parsed.rail,
        "file_sha256": parsed.file_sha256,
        "entry_count": len(parsed.entries),
        "total_credit_minor": total_cred,
        "total_debit_minor": total_deb,
        "structural_errors": parsed.structural_errors,
        "rail_warnings": parsed.rail_warnings,
        "entries_preview": [
            {
                "index": e.entry_index,
                "payee_id": e.payee_id,
                "payee_name": e.payee_name,
                "account_masked": mask_account(e.account_id),
                "amount_minor": e.amount_minor,
                "currency": e.currency,
                "direction": e.direction,
            }
            for e in parsed.entries[:25]
        ],
    }
    print(json.dumps(summary, indent=2))
    return 0 if not parsed.structural_errors else 2


def cmd_validate(args: argparse.Namespace) -> int:
    raw = Path(args.file).read_bytes()
    rail = args.rail or auto_detect_rail(raw)
    parsed = PARSERS[rail](raw, uk_modulus_table=_load_modulus(args.valacdos))
    ok = not parsed.structural_errors and not parsed.rail_warnings
    print(json.dumps({
        "rail": parsed.rail,
        "valid": ok,
        "file_sha256": parsed.file_sha256,
        "entry_count": len(parsed.entries),
        "structural_errors": parsed.structural_errors,
        "rail_warnings": parsed.rail_warnings,
    }, indent=2))
    return 0 if ok else 2


def cmd_init_keys(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    m_priv, m_pub = generate_keypair()
    a_priv, a_pub = generate_keypair()
    r_priv, r_pub = generate_keypair()
    org_hmac_key = os.urandom(32)

    save_encrypted_key(out_dir / "maker.key.json", "MAKER", m_priv, args.maker_passphrase, org_hmac_key=org_hmac_key)
    save_encrypted_key(out_dir / "approver.key.json", "APPROVER", a_priv, args.approver_passphrase)
    save_encrypted_key(out_dir / "admin_recovery.key.json", "ADMIN_RECOVERY", r_priv, args.admin_passphrase)

    lf = PayeeLockfile(args.org_name, org_hmac_key, m_pub, a_pub, admin_recovery_pub=r_pub)
    lf.save(out_dir / "payees.lock.json")
    print(json.dumps({
        "status": "INITIALIZED",
        "org_name": args.org_name,
        "maker_pubkey": m_pub,
        "approver_pubkey": a_pub,
        "admin_recovery_pubkey": r_pub,
        "lockfile": str(out_dir / "payees.lock.json"),
    }, indent=2))
    return 0


def cmd_seed(args: argparse.Namespace) -> int:
    m_priv, _, org_hmac = load_encrypted_key(Path(args.maker_key), args.maker_passphrase)
    a_priv, _, _ = load_encrypted_key(Path(args.approver_key), args.approver_passphrase)
    if org_hmac is None:
        raise ValueError("Maker keystore does not contain org_hmac_key.")
    lf = PayeeLockfile.load(Path(args.lockfile), org_hmac)
    raw = Path(args.file).read_bytes()
    rail = args.rail or auto_detect_rail(raw)
    parsed = PARSERS[rail](raw, uk_modulus_table=_load_modulus(args.valacdos))
    if parsed.structural_errors:
        print(json.dumps({"error": "Cannot seed from structurally invalid file", "errors": parsed.structural_errors}, indent=2), file=sys.stderr)
        return 2
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    today = datetime.date.today().isoformat()
    for e in parsed.entries:
        lf.enroll_or_update_payee(
            maker_priv=m_priv,
            approver_priv=a_priv,
            payee_id=e.payee_id or e.payee_name,
            payee_name=e.payee_name,
            rail=e.rail,
            bank_id=e.bank_id,
            account_id=e.account_id,
            historical_amounts_cents=[e.amount_minor],
            last_paid_date=today,
            oob_method="SEEDED_VERIFIED_BATCH",
            oob_verifier=args.verifier,
            oob_note=f"Seeded from verified batch sha256={parsed.file_sha256[:12]}",
            timestamp=ts,
        )
    lf.save(Path(args.lockfile))
    print(json.dumps({"status": "SEEDED", "enrolled_count": len(parsed.entries), "head_hash": lf.head_hash()}, indent=2))
    return 0


def cmd_preflight(args: argparse.Namespace) -> int:
    _, _, org_hmac = load_encrypted_key(Path(args.maker_key), args.maker_passphrase)
    if org_hmac is None:
        raise ValueError("Maker keystore does not contain org_hmac_key.")
    lf = PayeeLockfile.load(Path(args.lockfile), org_hmac)
    raw = Path(args.file).read_bytes()
    rail = args.rail or auto_detect_rail(raw)
    report = run_batchseal_preflight(
        raw,
        rail,
        lf,
        org_hmac,
        eval_date=args.eval_date or datetime.date.today().isoformat(),
        uk_modulus_table=_load_modulus(args.valacdos),
    )
    out = {
        "decision": report.decision,
        "rail": report.rail,
        "file_sha256": report.file_sha256,
        "lockfile_head_hash": report.lockfile_head_hash,
        "entry_count": report.entry_count,
        "total_credit_minor": report.total_credit_minor,
        "total_debit_minor": report.total_debit_minor,
        "elapsed_ms": round(report.elapsed_ms, 2),
        "findings": [f.__dict__ for f in report.findings],
    }

    if args.cert_out and args.approver_key and args.approver_passphrase:
        a_priv, a_pub, _ = load_encrypted_key(Path(args.approver_key), args.approver_passphrase)
        cert = issue_audit_certificate(report, a_priv, a_pub, args.approver_name or "Controller", override_reason=args.override_reason)
        Path(args.cert_out).write_text(json.dumps(cert, indent=2) + "\n", encoding="utf-8")
        if args.html_out:
            Path(args.html_out).write_text(render_certificate_html(cert), encoding="utf-8")
        out["certificate_path"] = args.cert_out

    print(json.dumps(out, indent=2))
    return 0 if report.decision == "PASS" else (1 if report.decision == "HOLD_FOR_APPROVAL" else 2)


def cmd_propose_change(args: argparse.Namespace) -> int:
    m_priv, _, org_hmac = load_encrypted_key(Path(args.maker_key), args.maker_passphrase)
    if org_hmac is None:
        raise ValueError("Maker keystore does not contain org_hmac_key.")
    lf = PayeeLockfile.load(Path(args.lockfile), org_hmac)
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    proposal = lf.propose_payee_update(
        maker_priv=m_priv,
        payee_id=args.payee_id,
        payee_name=args.payee_name,
        rail=args.rail,
        bank_id=args.bank_id,
        account_id=args.account_id,
        historical_amounts_minor=[int(x) for x in args.history.split(",")] if args.history else [],
        last_paid_date=args.last_paid_date or datetime.date.today().isoformat(),
        oob_method=args.oob_method,
        oob_verifier=args.oob_verifier,
        oob_note=args.oob_note,
        timestamp=ts,
    )
    Path(args.out).write_text(json.dumps(proposal, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status": "PROPOSAL_CREATED", "proposal_path": args.out, "event_hash": proposal["event_hash"]}, indent=2))
    return 0


def cmd_approve_change(args: argparse.Namespace) -> int:
    a_priv, _, _ = load_encrypted_key(Path(args.approver_key), args.approver_passphrase)
    # Approver device does NOT need org_hmac_key to countersign a blinded .proposal.json
    lf = PayeeLockfile.load(Path(args.lockfile), b"")
    proposal = json.loads(Path(args.proposal).read_text(encoding="utf-8"))
    ev_hash = lf.approve_proposal(proposal, a_priv)
    lf.save(Path(args.lockfile))
    print(json.dumps({"status": "APPROVED_AND_APPENDED", "event_hash": ev_hash, "head_hash": lf.head_hash()}, indent=2))
    return 0


def cmd_verify_cert(args: argparse.Namespace) -> int:
    cert_doc = json.loads(Path(args.cert).read_text(encoding="utf-8"))
    raw = Path(args.file).read_bytes() if args.file else None
    ok, msg = verify_audit_certificate(cert_doc, payment_file_bytes=raw)
    print(json.dumps({"valid": ok, "message": msg, "decision": cert_doc.get("certificate", {}).get("decision")}, indent=2))
    return 0 if ok else 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="batchseal", description="BatchSeal — Local-first cryptographic pre-flight gate for outbound payment batches.")
    sub = p.add_subparsers(dest="command", required=True)

    p_ins = sub.add_parser("inspect", help="Stateless offline inspection and human-readable batch summary.")
    p_ins.add_argument("file")
    p_ins.add_argument("--rail", choices=sorted(PARSERS.keys()))
    p_ins.add_argument("--valacdos", help="Optional path to Vocalink valacdos.txt for UK modulus checking.")
    p_ins.set_defaults(func=cmd_inspect)

    p_val = sub.add_parser("validate", help="Stateless syntax, checksum, and Nacha 2026 descriptor validation.")
    p_val.add_argument("file")
    p_val.add_argument("--rail", choices=sorted(PARSERS.keys()))
    p_val.add_argument("--valacdos")
    p_val.set_defaults(func=cmd_validate)

    p_init = sub.add_parser("init-keys", help="Initialize encrypted Maker, Approver, and Admin Recovery keystores + lockfile.")
    p_init.add_argument("--org-name", required=True)
    p_init.add_argument("--out-dir", required=True)
    p_init.add_argument("--maker-passphrase", required=True)
    p_init.add_argument("--approver-passphrase", required=True)
    p_init.add_argument("--admin-passphrase", required=True)
    p_init.set_defaults(func=cmd_init_keys)

    p_seed = sub.add_parser("seed", help="Seed payees.lock.json from a previously verified payment batch.")
    p_seed.add_argument("file")
    p_seed.add_argument("--lockfile", required=True)
    p_seed.add_argument("--maker-key", required=True)
    p_seed.add_argument("--maker-passphrase", required=True)
    p_seed.add_argument("--approver-key", required=True)
    p_seed.add_argument("--approver-passphrase", required=True)
    p_seed.add_argument("--verifier", default="Controller")
    p_seed.add_argument("--rail", choices=sorted(PARSERS.keys()))
    p_seed.add_argument("--valacdos")
    p_seed.set_defaults(func=cmd_seed)

    p_pre = sub.add_parser("preflight", help="Run 10-rule cryptographic pre-flight verification against payees.lock.json.")
    p_pre.add_argument("file")
    p_pre.add_argument("--lockfile", required=True)
    p_pre.add_argument("--maker-key", required=True)
    p_pre.add_argument("--maker-passphrase", required=True)
    p_pre.add_argument("--rail", choices=sorted(PARSERS.keys()))
    p_pre.add_argument("--eval-date")
    p_pre.add_argument("--valacdos")
    p_pre.add_argument("--cert-out")
    p_pre.add_argument("--html-out")
    p_pre.add_argument("--approver-key")
    p_pre.add_argument("--approver-passphrase")
    p_pre.add_argument("--approver-name")
    p_pre.add_argument("--override-reason")
    p_pre.set_defaults(func=cmd_preflight)

    p_prop = sub.add_parser("propose-change", help="Maker step: create a zero-plaintext .proposal.json for Approver signing.")
    p_prop.add_argument("--lockfile", required=True)
    p_prop.add_argument("--maker-key", required=True)
    p_prop.add_argument("--maker-passphrase", required=True)
    p_prop.add_argument("--payee-id", required=True)
    p_prop.add_argument("--payee-name", required=True)
    p_prop.add_argument("--rail", required=True, choices=sorted(PARSERS.keys()))
    p_prop.add_argument("--bank-id", required=True)
    p_prop.add_argument("--account-id", required=True)
    p_prop.add_argument("--oob-method", default="CALLBACK_ON_FILE_NUMBER")
    p_prop.add_argument("--oob-verifier", required=True)
    p_prop.add_argument("--oob-note", default="")
    p_prop.add_argument("--history", default="")
    p_prop.add_argument("--last-paid-date")
    p_prop.add_argument("--out", required=True)
    p_prop.set_defaults(func=cmd_propose_change)

    p_app = sub.add_parser("approve-change", help="Approver step: verify and countersign .proposal.json on a separate device.")
    p_app.add_argument("--lockfile", required=True)
    p_app.add_argument("--proposal", required=True)
    p_app.add_argument("--approver-key", required=True)
    p_app.add_argument("--approver-passphrase", required=True)
    p_app.set_defaults(func=cmd_approve_change)

    p_ver = sub.add_parser("verify-cert", help="Independently verify a batchseal.cert.v1 certificate offline.")
    p_ver.add_argument("cert")
    p_ver.add_argument("--file", help="Optional payment batch file to verify exact SHA-256 digest binding.")
    p_ver.set_defaults(func=cmd_verify_cert)

    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
