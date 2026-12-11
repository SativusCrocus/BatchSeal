"""Command-line interface for BatchSeal (Apache-2.0 Core + Local Pro Desktop UI & Compliance Packs)."""
from __future__ import annotations

import argparse
import getpass
import datetime
import json
import os
from pathlib import Path
import sys

from batchseal.audit.certificate import issue_audit_certificate, render_certificate_html, verify_audit_certificate
from batchseal.audit.pack import export_annual_compliance_pack, verify_compliance_pack
from batchseal.crypto.keystore import load_encrypted_key, save_encrypted_key
from batchseal.crypto.primitives import generate_keypair, mask_account
from batchseal.desktop.server import create_local_server
from batchseal.engine.lockfile import PayeeLockfile
from batchseal.engine.preflight import run_batchseal_preflight
from batchseal.storage import atomic_json, atomic_bytes, read_bytes
from batchseal.parsers import PARSERS, auto_detect_rail, load_valacdos_table


def _load_modulus(valacdos_path):
    return load_valacdos_table(Path(valacdos_path)) if valacdos_path else None


def cmd_inspect(args) -> int:
    raw = read_bytes(Path(args.file))
    rail = args.rail or auto_detect_rail(raw)
    parsed = PARSERS[rail](raw, uk_modulus_table=_load_modulus(args.valacdos))
    print(json.dumps({
        "rail": parsed.rail, "file_sha256": parsed.file_sha256, "entry_count": len(parsed.entries),
        "total_credit_minor": sum(e.amount_minor for e in parsed.entries if e.direction == "CREDIT"),
        "total_debit_minor": sum(e.amount_minor for e in parsed.entries if e.direction == "DEBIT"),
        "structural_errors": parsed.structural_errors, "rail_warnings": parsed.rail_warnings,
        "entries_preview": [
            {"index": e.entry_index, "payee_id": e.payee_id, "payee_name": e.payee_name,
             "account_masked": mask_account(e.account_id), "amount_minor": e.amount_minor, "currency": e.currency}
            for e in parsed.entries[:25]
        ],
    }, indent=2))
    return 0 if not parsed.structural_errors else 2


def cmd_validate(args) -> int:
    raw = read_bytes(Path(args.file))
    rail = args.rail or auto_detect_rail(raw)
    parsed = PARSERS[rail](raw, uk_modulus_table=_load_modulus(args.valacdos))
    ok = not parsed.structural_errors and not parsed.rail_warnings
    print(json.dumps({"rail": parsed.rail, "valid": ok, "file_sha256": parsed.file_sha256,
                      "entry_count": len(parsed.entries), "structural_errors": parsed.structural_errors,
                      "rail_warnings": parsed.rail_warnings}, indent=2))
    return 0 if ok else 2


def cmd_init_keys(args) -> int:
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    if any((out_dir / name).exists() or (out_dir / name).is_symlink() for name in ("maker.key.json", "approver.key.json", "admin_recovery.key.json", "payees.lock.json")):
        raise ValueError("VAULT_ALREADY_EXISTS")
    m_priv, m_pub = generate_keypair()
    a_priv, a_pub = generate_keypair()
    r_priv, r_pub = generate_keypair()
    org_hmac = os.urandom(32)
    save_encrypted_key(out_dir / "maker.key.json", "MAKER", m_priv, args.maker_passphrase, org_hmac_key=org_hmac)
    save_encrypted_key(out_dir / "approver.key.json", "APPROVER", a_priv, args.approver_passphrase)
    save_encrypted_key(out_dir / "admin_recovery.key.json", "ADMIN_RECOVERY", r_priv, args.admin_passphrase, org_hmac_key=org_hmac)
    lf = PayeeLockfile(args.org_name, org_hmac, m_pub, a_pub, admin_recovery_pub=r_pub)
    lf.save(out_dir / "payees.lock.json")
    print(json.dumps({"status": "INITIALIZED", "lockfile": str(out_dir / "payees.lock.json")}, indent=2))
    return 0


def cmd_seed(args) -> int:
    m_priv, _, org_hmac = load_encrypted_key(Path(args.maker_key), args.maker_passphrase)
    a_priv, _, _ = load_encrypted_key(Path(args.approver_key), args.approver_passphrase)
    lf = PayeeLockfile.load(Path(args.lockfile), org_hmac)
    raw = read_bytes(Path(args.file))
    rail = args.rail or auto_detect_rail(raw)
    parsed = PARSERS[rail](raw, uk_modulus_table=_load_modulus(args.valacdos))
    if parsed.structural_errors or parsed.rail_warnings or not parsed.entries or len(parsed.entries) > 200 or lf.data["events"]:
        print(json.dumps({"error": "Seed requires an empty registry and clean nonempty batch", "errors": parsed.structural_errors}, indent=2), file=sys.stderr)
        return 2
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    today = datetime.date.today().isoformat()
    for e in parsed.entries:
        lf.enroll_or_update_payee(
            maker_priv=m_priv, approver_priv=a_priv, payee_id=e.payee_id or e.payee_name,
            payee_name=e.payee_name, rail=e.rail, bank_id=e.bank_id, account_id=e.account_id,
            historical_amounts_cents=[e.amount_minor], last_paid_date=today,
            oob_method="SEEDED_VERIFIED_BATCH", oob_verifier=args.verifier,
            oob_note=f"Seeded sha256={parsed.file_sha256[:12]}", timestamp=ts,
        )
    lf.save(Path(args.lockfile))
    print(json.dumps({"status": "SEEDED", "enrolled_count": len(parsed.entries), "head_hash": lf.head_hash()}, indent=2))
    return 0


def cmd_preflight(args) -> int:
    _, maker_pub, org_hmac = load_encrypted_key(Path(args.maker_key), args.maker_passphrase)
    lf = PayeeLockfile.load(Path(args.lockfile), org_hmac)
    raw = read_bytes(Path(args.file))
    rail = args.rail or auto_detect_rail(raw)
    rep = run_batchseal_preflight(raw, rail, lf, org_hmac, eval_date=args.eval_date or datetime.date.today().isoformat(), uk_modulus_table=_load_modulus(args.valacdos), synthetic_demo=args.synthetic_demo, trusted_maker_pubkey=maker_pub, trusted_checkpoint=json.loads(Path(args.trust_checkpoint).read_text(encoding="utf-8")) if args.trust_checkpoint else None)
    out = {"trust_mode": rep.trust_mode, "decision": rep.decision, "rail": rep.rail, "file_sha256": rep.file_sha256,
           "lockfile_head_hash": rep.lockfile_head_hash, "entry_count": rep.entry_count,
           "elapsed_ms": round(rep.elapsed_ms, 2), "findings": [f.__dict__ for f in rep.findings]}
    if args.cert_out and args.approver_key:
        a_priv, a_pub, _ = load_encrypted_key(Path(args.approver_key), args.approver_passphrase)
        if a_pub != lf.current_keys()[1]:
            raise PermissionError("CERTIFICATE_SIGNER_NOT_ACTIVE_APPROVER")
        cert = issue_audit_certificate(rep, a_priv, a_pub, args.approver_name or "Controller", override_reason=args.override_reason)
        atomic_json(Path(args.cert_out), cert)
        if args.html_out:
            atomic_bytes(Path(args.html_out), render_certificate_html(cert).encode())
        out["certificate_path"] = args.cert_out
    print(json.dumps(out, indent=2))
    return 0 if rep.decision == "PASS" else (1 if rep.decision == "HOLD_FOR_APPROVAL" else 2)


def cmd_propose_change(args) -> int:
    m_priv, _, org_hmac = load_encrypted_key(Path(args.maker_key), args.maker_passphrase)
    lf = PayeeLockfile.load(Path(args.lockfile), org_hmac)
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    prop = lf.propose_payee_update(
        maker_priv=m_priv, payee_id=args.payee_id, payee_name=args.payee_name, rail=args.rail,
        bank_id=args.bank_id, account_id=args.account_id,
        historical_amounts_minor=[int(x) for x in args.history.split(",")] if args.history else [],
        last_paid_date=args.last_paid_date or datetime.date.today().isoformat(),
        oob_method=args.oob_method, oob_verifier=args.oob_verifier, oob_note=args.oob_note, timestamp=ts,
    )
    atomic_json(Path(args.out), prop)
    print(json.dumps({"status": "PROPOSAL_CREATED", "event_hash": prop["event_hash"]}, indent=2))
    return 0


def cmd_approve_change(args) -> int:
    a_priv, _, _ = load_encrypted_key(Path(args.approver_key), args.approver_passphrase)
    lf = PayeeLockfile.load(Path(args.lockfile), b"")
    ev_hash = lf.approve_proposal(json.loads(Path(args.proposal).read_text(encoding="utf-8")), a_priv)
    lf.save(Path(args.lockfile))
    print(json.dumps({"status": "APPROVED_AND_APPENDED", "event_hash": ev_hash}, indent=2))
    return 0


def cmd_verify_cert(args) -> int:
    cert_doc = json.loads(Path(args.cert).read_text(encoding="utf-8"))
    raw = read_bytes(Path(args.file)) if args.file else None
    ok, msg = verify_audit_certificate(cert_doc, payment_file_bytes=raw, trusted_approver_pubkey=args.trusted_approver, trusted_head_hash=args.trusted_head)
    print(json.dumps({"valid": ok, "message": msg}, indent=2))
    return 0 if ok else 2


def cmd_export_pack(args) -> int:
    a_priv, _, _ = load_encrypted_key(Path(args.approver_key), args.approver_passphrase)
    doc = export_annual_compliance_pack(
        lockfile_path=Path(args.lockfile), certs_dir=Path(args.certs_dir) if args.certs_dir else None,
        out_zip_path=Path(args.out), approver_priv=a_priv, approver_name=args.approver_name, audit_period=args.period,
    )
    print(json.dumps({"status": "EXPORTED", "out": args.out, "summary": doc["manifest"]["summary"]}, indent=2))
    return 0


def cmd_verify_pack(args) -> int:
    ok, errs = verify_compliance_pack(Path(args.pack), trusted_checkpoint=json.loads(Path(args.trust_checkpoint).read_text(encoding="utf-8")) if args.trust_checkpoint else None)
    print(json.dumps({"valid": ok, "errors": errs}, indent=2))
    return 0 if ok else 2


def cmd_checkpoint(args) -> int:
    lf = PayeeLockfile.load(Path(args.lockfile), b"")
    print(json.dumps(lf.trust_checkpoint(), indent=2))
    return 0


def cmd_license(args):
    from batchseal.licensing.offline import LicenseStore, license_status
    from batchseal.storage import read_json
    vendor = read_bytes(Path(args.vendor_key), 1024).decode().strip() if args.vendor_key else None
    root = Path(args.state_dir)
    if args.activate:
        result = LicenseStore(root, vendor).activate(read_json(Path(args.activate), 65536))
    elif args.revocations:
        result = LicenseStore(root, vendor).revoke(read_json(Path(args.revocations), 65536))
    else:
        result = license_status(root, vendor)
    print(json.dumps(result, indent=2))
    return 0


def cmd_ui(args) -> int:
    srv, port = create_local_server(args.port, workspace=Path(args.workspace), vendor_pubkey=read_bytes(Path(args.vendor_key), 1024).decode().strip() if args.vendor_key else None, licensed=args.licensed)
    print(f"BatchSeal Local Pro UI listening on 127.0.0.1 port {port} (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.server_close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="batchseal", description="BatchSeal — Local-first cryptographic pre-flight gate.")
    p.add_argument("--version", action="version", version="BatchSeal 0.5.0rc1")
    sub = p.add_subparsers(dest="command", required=True)

    for name, fn, help_txt in [("inspect", cmd_inspect, "Offline batch summary."), ("validate", cmd_validate, "Stateless syntax/Nacha 2026 validation.")]:
        sp = sub.add_parser(name, help=help_txt)
        sp.add_argument("file"); sp.add_argument("--rail", choices=sorted(PARSERS.keys())); sp.add_argument("--valacdos")
        sp.set_defaults(func=fn)

    p_init = sub.add_parser("init-keys", help="Initialize encrypted Maker/Approver/Admin keystores.")
    p_init.add_argument("--org-name", required=True); p_init.add_argument("--out-dir", required=True)
    p_init.add_argument("--maker-passphrase", help="Synthetic automation only; omit for hidden prompt"); p_init.add_argument("--approver-passphrase", help="Synthetic automation only; omit for hidden prompt"); p_init.add_argument("--admin-passphrase", help="Synthetic automation only; omit for hidden prompt")
    p_init.set_defaults(func=cmd_init_keys)

    p_seed = sub.add_parser("seed", help="Seed lockfile from verified payment batch.")
    p_seed.add_argument("file"); p_seed.add_argument("--lockfile", required=True); p_seed.add_argument("--maker-key", required=True)
    p_seed.add_argument("--maker-passphrase", help="Synthetic automation only; omit for hidden prompt"); p_seed.add_argument("--approver-key", required=True); p_seed.add_argument("--approver-passphrase", help="Synthetic automation only; omit for hidden prompt")
    p_seed.add_argument("--verifier", default="Controller"); p_seed.add_argument("--rail", choices=sorted(PARSERS.keys())); p_seed.add_argument("--valacdos")
    p_seed.set_defaults(func=cmd_seed)

    p_pre = sub.add_parser("preflight", help="Run 10-rule pre-flight verification.")
    p_pre.add_argument("file"); p_pre.add_argument("--lockfile", required=True); p_pre.add_argument("--maker-key", required=True); p_pre.add_argument("--maker-passphrase", help="Synthetic automation only; omit for hidden prompt")
    p_pre.add_argument("--rail", choices=sorted(PARSERS.keys())); p_pre.add_argument("--eval-date"); p_pre.add_argument("--valacdos")
    p_pre.add_argument("--cert-out"); p_pre.add_argument("--html-out"); p_pre.add_argument("--approver-key"); p_pre.add_argument("--approver-passphrase"); p_pre.add_argument("--approver-name"); p_pre.add_argument("--override-reason")
    p_pre.add_argument("--trust-checkpoint", help="Independently reviewed registry checkpoint JSON")
    p_pre.add_argument("--synthetic-demo", action="store_true", help="Explicitly allow unpinned synthetic evaluation; never payment authorisation")
    p_pre.set_defaults(func=cmd_preflight)

    p_prop = sub.add_parser("propose-change", help="Maker: create blinded .proposal.json.")
    for arg in ("--lockfile", "--maker-key", "--maker-passphrase", "--payee-id", "--payee-name", "--bank-id", "--account-id", "--oob-verifier", "--out"):
        p_prop.add_argument(arg, required=not arg.endswith("passphrase"))
    p_prop.add_argument("--rail", required=True, choices=sorted(PARSERS.keys())); p_prop.add_argument("--oob-method", default="CALLBACK_ON_FILE_NUMBER")
    p_prop.add_argument("--oob-note", default=""); p_prop.add_argument("--history", default=""); p_prop.add_argument("--last-paid-date")
    p_prop.set_defaults(func=cmd_propose_change)

    p_app = sub.add_parser("approve-change", help="Approver: countersign .proposal.json.")
    for arg in ("--lockfile", "--proposal", "--approver-key", "--approver-passphrase"):
        p_app.add_argument(arg, required=not arg.endswith("passphrase"))
    p_app.set_defaults(func=cmd_approve_change)

    p_vc = sub.add_parser("verify-cert", help="Verify batchseal.cert.v1 offline.")
    p_vc.add_argument("cert"); p_vc.add_argument("--file")
    p_vc.add_argument("--trusted-approver"); p_vc.add_argument("--trusted-head")
    p_vc.set_defaults(func=cmd_verify_cert)

    p_ep = sub.add_parser("export-pack", help="Export signed Annual Compliance Pack (.zip).")
    p_ep.add_argument("--lockfile", required=True); p_ep.add_argument("--certs-dir"); p_ep.add_argument("--out", required=True)
    p_ep.add_argument("--approver-key", required=True); p_ep.add_argument("--approver-passphrase", help="Synthetic automation only; omit for hidden prompt")
    p_ep.add_argument("--approver-name", default="Controller"); p_ep.add_argument("--period", default="FY2026")
    p_ep.set_defaults(func=cmd_export_pack)

    p_vp = sub.add_parser("verify-pack", help="Verify Annual Compliance Pack (.zip) offline.")
    p_vp.add_argument("pack")
    p_vp.add_argument("--trust-checkpoint")
    p_vp.set_defaults(func=cmd_verify_pack)

    p_cp = sub.add_parser("checkpoint", help="Export a registry checkpoint for independent review and storage.")
    p_cp.add_argument("--lockfile", required=True)
    p_cp.set_defaults(func=cmd_checkpoint)

    p_ui = sub.add_parser("ui", help="Launch 127.0.0.1 localhost Pro Web UI.")
    p_ui.add_argument("--port", type=int, default=8765)
    p_ui.add_argument("--workspace", default=".", help="Restrict desktop file paths to this directory")
    p_ui.add_argument("--licensed", action="store_true", help="Enforce signed Practice entitlement for client creation and enrolment")
    p_ui.add_argument("--vendor-key", help="Independently trusted vendor public key file, base64")
    p_ui.set_defaults(func=cmd_ui)

    p_lic = sub.add_parser("license", help="Offline signed activation, renewal, revocation and status")
    p_lic.add_argument("--state-dir", default="./licensing")
    p_lic.add_argument("--vendor-key")
    group = p_lic.add_mutually_exclusive_group()
    group.add_argument("--activate")
    group.add_argument("--revocations")
    p_lic.set_defaults(func=cmd_license)

    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        roles = {"init-keys": ("maker", "approver", "admin"), "seed": ("maker", "approver"),
                 "preflight": ("maker", "approver") if args.cert_out and args.approver_key else ("maker",)
                 } if args.command == "preflight" else {"init-keys": ("maker", "approver", "admin"),
                 "seed": ("maker", "approver"), "propose-change": ("maker",),
                 "approve-change": ("approver",), "export-pack": ("approver",)}
        for role in roles.get(args.command, ()):
            name = role + "_passphrase"
            if getattr(args, name, None) is None:
                if not sys.stdin.isatty():
                    raise ValueError("INTERACTIVE_SECRET_ENTRY_REQUIRED")
                value = getpass.getpass(role.title() + " passphrase: ")
                if args.command == "init-keys":
                    if len(value) < 12 or value != getpass.getpass("Confirm passphrase: "):
                        raise ValueError("PASSPHRASE_CONFIRMATION_OR_LENGTH_FAILED")
                setattr(args, name, value)
        return args.func(args)
    except (ValueError, OSError, KeyError, TypeError):
        print(json.dumps({"error": "OPERATION_REJECTED", "action": "Check inputs, trust pins, permissions and concurrent writers; no payment is authorised."}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
