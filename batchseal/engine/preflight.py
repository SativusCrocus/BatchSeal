"""10-rule deterministic rail-agnostic pre-flight verification engine (R01-R10)."""
from __future__ import annotations

import datetime
import statistics
import time
from typing import Dict, List, Optional, Tuple

from batchseal.crypto.primitives import blind_account, mask_account, sha256_hex
from batchseal.engine.lockfile import PayeeLockfile
from batchseal.models import Finding, PreFlightReport
from batchseal.parsers import PARSERS, SYNTHETIC_UK_MODULUS_TABLE
from batchseal.parsers.checksums import near_name_distance, name_skeleton


def _run_preflight(
    raw_bytes: bytes,
    rail: str,
    lockfile: PayeeLockfile,
    org_hmac_key: bytes,
    prior_batch_obligations: Optional[set] = None,
    dual_approval_threshold_cents: int = 1_000_000,
    hard_cap_cents: int = 5_000_000,
    dormancy_days: int = 180,
    eval_date: Optional[str] = None,
    uk_modulus_table: Optional[List[Tuple[int, int, str, List[int]]]] = SYNTHETIC_UK_MODULUS_TABLE,
    trusted_checkpoint: Optional[dict] = None,
    trusted_maker_pubkey: Optional[str] = None,
) -> PreFlightReport:
    t0 = time.perf_counter()
    findings: List[Finding] = []
    prior_obligations = prior_batch_obligations or set()

    try:
        ok_lock, lock_errs = lockfile.verify_integrity()
        if ok_lock and trusted_checkpoint is not None and not lockfile.verify_checkpoint(trusted_checkpoint):
            ok_lock, lock_errs = False, ["TRUST_CHECKPOINT_MISMATCH"]
        if ok_lock and trusted_maker_pubkey is not None and lockfile.current_keys()[0] != trusted_maker_pubkey:
            ok_lock, lock_errs = False, ["TRUSTED_MAKER_KEY_MISMATCH"]
        if ok_lock and (not isinstance(org_hmac_key, bytes) or len(org_hmac_key) != 32):
            ok_lock, lock_errs = False, ["INVALID_ORGANISATION_HMAC_KEY"]
        head = lockfile.head_hash()
    except (ValueError, TypeError, KeyError, AttributeError, IndexError):
        ok_lock, lock_errs, head = False, ["MALFORMED_LOCKFILE"], ""
    if not ok_lock:
        for e in lock_errs:
            findings.append(Finding("R10_LOCKFILE_TAMPER_FAIL_CLOSED", "CRITICAL", None, "SYSTEM", e))
        return PreFlightReport("BLOCK_FAIL_CLOSED", rail, sha256_hex(raw_bytes), head, 0, 0, 0, findings, (time.perf_counter() - t0) * 1000.0)

    parser = PARSERS.get(rail)
    if parser is None:
        findings.append(Finding("R09_STRUCTURAL_INTEGRITY", "CRITICAL", None, "FILE", f"UNSUPPORTED_RAIL: {rail}"))
        return PreFlightReport("BLOCK_FAIL_CLOSED", rail, sha256_hex(raw_bytes), lockfile.head_hash(), 0, 0, 0, findings, (time.perf_counter() - t0) * 1000.0)

    parsed = parser(raw_bytes, uk_modulus_table=uk_modulus_table)
    if not parsed.entries:
        findings.append(Finding("R09_STRUCTURAL_INTEGRITY", "CRITICAL", None, "FILE", "NO_PAYMENT_ENTRIES"))
    for err in parsed.structural_errors:
        findings.append(Finding("R09_STRUCTURAL_INTEGRITY", "CRITICAL", None, "FILE", err))
    for warn in parsed.rail_warnings:
        findings.append(Finding("R09_NACHA_2026_COMPLIANCE", "HIGH", None, "BATCH", warn))

    by_id, by_skel, locked_by_fp = lockfile.materialized_state()
    eval_dt = datetime.date.fromisoformat(eval_date) if eval_date else datetime.date.today()
    batch_fp_to_payees: Dict[str, set] = {}
    batch_seen_obligations: set = set()
    batch_payee_payments: Dict[str, List[Tuple[int, int, str]]] = {}
    total_cred = total_deb = 0
    lookalike_comparisons = 0

    for entry in parsed.entries:
        if entry.direction == "CREDIT":
            total_cred += entry.amount_minor
        elif entry.direction == "DEBIT":
            total_deb += entry.amount_minor

        fp = blind_account(org_hmac_key, entry.rail, entry.bank_id, entry.account_id)
        pid = entry.payee_id.strip().upper()
        skel = name_skeleton(entry.payee_name)
        canonical_key = pid or skel

        matched_rec = by_id.get(pid) if pid else None
        matched_via_homoglyph_id_swap = False
        if matched_rec is None and skel and skel in by_skel:
            matched_via_homoglyph_id_swap = True
            matched_rec = by_skel[skel]

        if matched_via_homoglyph_id_swap:
            if matched_rec["account_fingerprint"] != fp or (pid and pid != matched_rec["payee_id"]):
                findings.append(Finding(
                    "R04_HOMOGLYPH_LOOKALIKE_PAYEE", "CRITICAL", entry.entry_index, entry.payee_name,
                    f"Unenrolled ID '{pid}' with name '{entry.payee_name}' collides with locked payee '{matched_rec['payee_name']}'.",
                ))
        elif matched_rec is not None:
            if matched_rec["account_fingerprint"] != fp:
                findings.append(Finding(
                    "R01_ACCOUNT_CHANGED", "CRITICAL", entry.entry_index, entry.payee_name,
                    f"Bank account CHANGED vs signed lockfile (locked={matched_rec['account_masked']}, batch={mask_account(entry.account_id)}).",
                ))
            hist = matched_rec.get("historical_amounts_cents", [])
            if hist:
                med, hmax = statistics.median(hist), max(hist)
                if entry.amount_minor > max(med * 3.0, hmax * 1.5) or entry.amount_minor > hard_cap_cents:
                    findings.append(Finding(
                        "R05_AMOUNT_OUTLIER", "HIGH", entry.entry_index, entry.payee_name,
                        f"Amount {entry.currency} {entry.amount_minor/100:,.2f} exceeds baseline.",
                    ))
            last_dt_str = matched_rec.get("last_paid_date", "")
            if last_dt_str:
                days_idle = (eval_dt - datetime.date.fromisoformat(last_dt_str)).days
                if days_idle > dormancy_days:
                    findings.append(Finding(
                        "R08_DORMANT_REACTIVATION", "MEDIUM", entry.entry_index, entry.payee_name,
                        f"Payee dormant for {days_idle} days (last paid {last_dt_str}).",
                    ))
        else:
            lookalike_hit = None
            for locked_skel, locked_rec in by_skel.items():
                if not skel or not locked_skel:
                    continue
                if abs(len(skel) - len(locked_skel)) > 2:
                    continue
                lookalike_comparisons += 1
                if lookalike_comparisons > 50000:
                    raise ValueError("LOOKALIKE_COMPARISON_LIMIT")
                dist = near_name_distance(skel, locked_skel)
                max_len = max(len(skel), len(locked_skel))
                if dist <= 2 and max_len >= 6 and (dist / max_len) <= 0.25:
                    lookalike_hit = locked_rec["payee_name"]
                    break
            if lookalike_hit:
                findings.append(Finding(
                    "R04_HOMOGLYPH_LOOKALIKE_PAYEE", "CRITICAL", entry.entry_index, entry.payee_name,
                    f"Unenrolled payee '{entry.payee_name}' closely impersonates locked payee '{lookalike_hit}'.",
                ))
            else:
                findings.append(Finding(
                    "R02_UNVERIFIED_NEW_PAYEE", "HIGH", entry.entry_index, entry.payee_name,
                    f"First-time payee '{entry.payee_name}' ({mask_account(entry.account_id)}) not enrolled.",
                ))
            if entry.amount_minor > hard_cap_cents:
                findings.append(Finding(
                    "R05_AMOUNT_OUTLIER", "HIGH", entry.entry_index, entry.payee_name,
                    f"New payee amount {entry.currency} {entry.amount_minor/100:,.2f} exceeds hard cap.",
                ))

        batch_fp_to_payees.setdefault(fp, set()).add(canonical_key)
        other_locked = set(locked_by_fp.get(fp, [])) - {canonical_key}
        if other_locked:
            findings.append(Finding(
                "R03_MULE_SHARED_ACCOUNT", "CRITICAL", entry.entry_index, entry.payee_name,
                f"Account ({mask_account(entry.account_id)}) collides with distinct locked payee(s): {sorted(other_locked)}.",
            ))

        ob_key = (canonical_key, entry.amount_minor, entry.direction)
        if ob_key in batch_seen_obligations or ob_key in prior_obligations:
            scope = "INTRA-BATCH" if ob_key in batch_seen_obligations else "CROSS-BATCH"
            findings.append(Finding(
                "R07_DUPLICATE_OBLIGATION", "HIGH", entry.entry_index, entry.payee_name,
                f"{scope} duplicate obligation for '{entry.payee_name}' {entry.currency} {entry.amount_minor/100:,.2f}.",
            ))
        batch_seen_obligations.add(ob_key)
        batch_payee_payments.setdefault(fp, []).append((entry.entry_index, entry.amount_minor, entry.payee_name))

    for fp, pkeys in batch_fp_to_payees.items():
        if len(pkeys) > 1:
            findings.append(Finding(
                "R03_MULE_SHARED_ACCOUNT", "CRITICAL", None, ", ".join(sorted(pkeys)),
                f"Intra-batch mule collision: {len(pkeys)} distinct payees route to identical account fp {fp[:12]}...",
            ))

    for fp, items in batch_payee_payments.items():
        if len(items) >= 2:
            amts = [a for _, a, _ in items]
            if all(a < dual_approval_threshold_cents for a in amts) and sum(amts) >= dual_approval_threshold_cents:
                findings.append(Finding(
                    "R06_SPLIT_PAYMENT_EVASION", "HIGH", items[0][0], items[0][2],
                    f"Split-payment structuring: {len(items)} sub-threshold entries sum to {sum(amts)/100:,.2f}.",
                ))

    severities = {f.severity for f in findings}
    decision = "BLOCK_FAIL_CLOSED" if "CRITICAL" in severities else ("HOLD_FOR_APPROVAL" if severities else "PASS")
    return PreFlightReport(
        decision=decision, rail=rail, file_sha256=parsed.file_sha256,
        lockfile_head_hash=lockfile.head_hash(), entry_count=len(parsed.entries),
        total_credit_minor=total_cred, total_debit_minor=total_deb,
        findings=findings, elapsed_ms=(time.perf_counter() - t0) * 1000.0,
    )


def run_batchseal_preflight(raw_bytes, rail, lockfile, org_hmac_key, *args,
                            synthetic_demo=False, **kwargs):
    """Fail closed at the public decision boundary; demos require explicit opt-in."""
    pinned = kwargs.get("trusted_checkpoint") is not None
    try:
        if not pinned and not synthetic_demo:
            raise ValueError("INDEPENDENT_TRUST_CHECKPOINT_REQUIRED")
        report = _run_preflight(raw_bytes, rail, lockfile, org_hmac_key, *args, **kwargs)
        report.trust_mode = "PINNED" if pinned and not synthetic_demo else "UNPINNED_SYNTHETIC_ONLY"
        return report
    except (ValueError, TypeError, KeyError, AttributeError, IndexError, OverflowError, RecursionError):
        # Never echo untrusted parser/registry data into logs or an exception response.
        return PreFlightReport("BLOCK_FAIL_CLOSED", rail, sha256_hex(raw_bytes), "", 0, 0, 0,
            [Finding("R10_UNVERIFIABLE_INPUT", "CRITICAL", None, "SYSTEM",
                     "INDEPENDENT_TRUST_CHECKPOINT_REQUIRED" if not pinned and not synthetic_demo
                     else "INVALID_OR_UNVERIFIABLE_INPUT")], 0, "UNVERIFIABLE")
