"""
Reproducible 28-Scenario Multi-Rail Adversarial Benchmark (Suite A: US/SEPA + Suite B: UK/AU/CA),
Baseline Comparisons, Privacy/Dual-Control/Two-Device/ROTATE_KEY/Keystore/Certificate Verification,
1,000-Entry Latency Tests, and End-to-End CLI Smoke Tests.
Uses 100% synthetic test fixtures (zero real bank accounts or credentials).
"""

import copy
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from batchseal import (
    PARSERS,
    SYNTHETIC_UK_MODULUS_TABLE,
    PayeeLockfile,
    blind_account,
    generate_keypair,
    issue_audit_certificate,
    load_encrypted_key,
    parse_iso20022_pain001,
    parse_nacha,
    render_certificate_html,
    run_batchseal_preflight,
    save_encrypted_key,
    verify_audit_certificate,
    verify_signature,
)
from batchseal.cli import main as cli_main


# =============================================================================
# Synthetic File Builders (100% Synthetic, Standards-Compliant)
# =============================================================================

def build_nacha_file(
    batches,
    odfi_routing="021000021",
    company_name="MAPLEVILLE TOWN",
    company_id="1987654321",
) -> bytes:
    lines = [
        f"101 {odfi_routing:>9}{company_id:>10}2612040930A094101{'FIRST MUNICIPAL BANK':<23}{company_name:<23}{'':<8}"
    ]
    total_entries = total_hash = total_deb = total_cred = 0
    for b_idx, batch in enumerate(batches, 1):
        sec, desc = batch["sec"], batch["desc"]
        eff, svc = batch.get("eff", "261205"), batch.get("service_class", "220")
        lines.append(
            f"5{svc:3}{company_name:<16}{'':<20}{company_id:<10}{sec:<3}{desc:<10}{eff:<6}{eff:<6}   1{odfi_routing[:8]}{b_idx:07d}"
        )
        b_entries = b_hash = b_deb = b_cred = 0
        for e_idx, e in enumerate(batch["entries"], 1):
            tx = e.get("tx_code", "22")
            routing, acct, amt = e["routing"], e["account"], e["amount_cents"]
            pid, pname = e["payee_id"], e["payee_name"]
            trace = f"{odfi_routing[:8]}{b_idx:02d}{e_idx:05d}"
            lines.append(
                f"6{tx:2}{routing[:8]}{routing[8:9]}{acct:<17}{amt:010d}{pid:<15}{pname[:22]:<22}  0{trace:15}"
            )
            b_entries += 1
            b_hash += int(routing[:8])
            if tx in ("22", "32", "23", "33"):
                b_cred += amt
            else:
                b_deb += amt
        lines.append(
            f"8{svc:3}{b_entries:06d}{b_hash % 10_000_000_000:010d}{b_deb:012d}{b_cred:012d}{company_id:<10}{'':<19}{'':<6}{odfi_routing[:8]}{b_idx:07d}"
        )
        total_entries += b_entries
        total_hash += b_hash
        total_deb += b_deb
        total_cred += b_cred
    raw_count = len(lines) + 1
    pad_needed = (10 - (raw_count % 10)) % 10
    blocks = (raw_count + pad_needed) // 10
    lines.append(
        f"9{len(batches):06d}{blocks:06d}{total_entries:08d}{total_hash % 10_000_000_000:010d}{total_deb:012d}{total_cred:012d}{'':<39}"
    )
    lines.extend(["9" * 94] * pad_needed)
    return ("\n".join(lines) + "\n").encode("ascii")


def build_pain001_xml(txs, msg_id="MSG-20261204-001", uk_gbdsc=False) -> bytes:
    ctrl_sum = sum(Decimal(t["amount_cents"]) / Decimal(100) for t in txs)
    tx_xml = []
    for i, t in enumerate(txs, 1):
        if uk_gbdsc:
            agt = f"<CdtrAgt><FinInstnId><ClrSysMmbId><ClrSysId><Cd>GBDSC</Cd></ClrSysId><MmbId>{t['sort_code']}</MmbId></ClrSysMmbId></FinInstnId></CdtrAgt>"
            acct = f"<CdtrAcct><Id><Othr><Id>{t['account']}</Id></Othr></Id></CdtrAcct>"
            ccy = t.get("currency", "GBP")
        else:
            agt = f"<CdtrAgt><FinInstnId><BICFI>{t.get('bic', 'DEUTDEFFXXX')}</BICFI></FinInstnId></CdtrAgt>"
            acct = f"<CdtrAcct><Id><IBAN>{t['iban']}</IBAN></Id></CdtrAcct>"
            ccy = t.get("currency", "EUR")
        tx_xml.append(
            f"<CdtTrfTxInf><PmtId><EndToEndId>{t.get('e2e', f'E2E-{i:04d}')}</EndToEndId></PmtId>"
            f'<Amt><InstdAmt Ccy="{ccy}">{Decimal(t["amount_cents"])/Decimal(100):.2f}</InstdAmt></Amt>'
            f"{agt}<Cdtr><Nm>{t['payee_name']}</Nm><Id><OrgId><Othr><Id>{t['payee_id']}</Id></Othr></OrgId></Id></Cdtr>{acct}</CdtTrfTxInf>"
        )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09"><CstmrCdtTrfInitn>'
        f"<GrpHdr><MsgId>{msg_id}</MsgId><CreDtTm>2026-12-04T09:00:00Z</CreDtTm>"
        f"<NbOfTxs>{len(txs)}</NbOfTxs><CtrlSum>{ctrl_sum:.2f}</CtrlSum></GrpHdr>"
        "<PmtInf><PmtInfId>PMT-BATCH-01</PmtInfId><PmtMtd>TRF</PmtMtd>"
        "<PmtTpInf><LclInstrm><Cd>SCT</Cd></LclInstrm></PmtTpInf>"
        f'<ReqdExctnDt><Dt>2026-12-05</Dt></ReqdExctnDt>{"".join(tx_xml)}</PmtInf>'
        "</CstmrCdtTrfInitn></Document>"
    ).encode("utf-8")


def build_uk_bacs_std18(entries, orig_sc="200000", orig_acct="11111111", work_code="1 DAILY") -> bytes:
    vol1 = f"VOL1{'000001':6}{'':31}{'123456':6}{'':32}1"
    hdr1 = f"HDR1{'A123456S':17}{'000001':6}{'':14}{' 26338':6}{' 26345':6}{'':27}"
    hdr2 = f"HDR2F{'':5}00100{'':65}"
    uhl1 = f"UHL1{' 26339':6}999999{'':4}00{'':6}{work_code:<9}001{'':40}"
    lines = [vol1, hdr1, hdr2, uhl1]
    cred_tot = cred_cnt = deb_tot = deb_cnt = 0
    for e in entries:
        tx = e.get("tx_code", "99")
        amt = e["amount_pence"]
        if tx in ("99", "Z4", "Z5"):
            cred_tot += amt
            cred_cnt += 1
        else:
            deb_tot += amt
            deb_cnt += 1
        lines.append(
            f"{e['sort_code']:6}{e['account']:8}0{tx:2}{orig_sc:6}{orig_acct:8}{'    ':4}"
            f"{amt:011d}{'MAPLE UK LTD':<18}{e['payee_id']:<18}{e['payee_name'][:18]:<18}"
        )
    # Self-balancing contra debit
    deb_tot += cred_tot
    deb_cnt += 1
    lines.append(
        f"{orig_sc:6}{orig_acct:8}017{orig_sc:6}{orig_acct:8}{'    ':4}"
        f"{cred_tot:011d}{'MAPLE UK LTD':<18}{'CONTRA':<18}{'CONTRA':<18}"
    )
    eof1 = "EOF1" + hdr1[4:]
    eof2 = "EOF2" + hdr2[4:]
    utl1 = f"UTL1{deb_tot:013d}{cred_tot:013d}{deb_cnt:07d}{cred_cnt:07d}{'':36}"
    lines.extend([eof1, eof2, utl1])
    return ("\n".join(lines) + "\n").encode("ascii")


def build_au_aba(entries, trace_bsb="062-000", trace_acct="123456789") -> bytes:
    hdr = f"0{'':17}01CBA{'':7}{'MAPLE AU PTY LTD':<26}123456{'VENDORPAY':<12}041226{'':40}"
    lines = [hdr]
    cred = deb = cnt = 0
    for e in entries:
        amt = e["amount_cents"]
        cred += amt
        cnt += 1
        lines.append(
            f"1{e['bsb']:7}{e['account']:>9} 50{amt:010d}{e['payee_name'][:32]:<32}"
            f"{e['payee_id'][:18]:<18}{trace_bsb:7}{trace_acct:>9}{'MAPLE AU':<16}00000000"
        )
    # Contra debit
    deb += cred
    cnt += 1
    lines.append(
        f"1{trace_bsb:7}{trace_acct:>9} 13{cred:010d}{'SELF BALANCING CONTRA':<32}"
        f"{'CONTRA':<18}{trace_bsb:7}{trace_acct:>9}{'MAPLE AU':<16}00000000"
    )
    net = abs(cred - deb)
    trl = f"7999-999{'':12}{net:010d}{cred:010d}{deb:010d}{'':24}{cnt:06d}{'':40}"
    lines.append(trl)
    return ("\r\n".join(lines) + "\r\n").encode("ascii")


def build_ca_cpa005(entries) -> bytes:
    hdr = f"A0000000010000012345000102633800100{'':14}CAD{'':1412}"
    lines = [hdr]
    cred_val = cred_cnt = 0
    rec_num = 2
    for i in range(0, len(entries), 6):
        chunk = entries[i : i + 6]
        segs = []
        for e in chunk:
            amt = e["amount_cents"]
            cred_val += amt
            cred_cnt += 1
            seg = (
                f"200{amt:010d}026339{e['inst_id']:9}{e['account']:<12}{'0'*25}{'MAPLE CA':<15}"
                f"{e['payee_name'][:30]:<30}{'MAPLE CA CORP':<30}{'0000012345':10}"
                f"{e['payee_id'][:19]:<19}{'000300012':9}{'111222333':<12}{'':15}{'':22}{'':2}00000000000"
            )
            assert len(seg) == 240, f"CPA005 seg len {len(seg)}"
            segs.append(seg)
        while len(segs) < 6:
            segs.append(" " * 240)
        rec = f"C{rec_num:09d}00000123450001" + "".join(segs)
        assert len(rec) == 1464
        lines.append(rec)
        rec_num += 1
    trl = f"Z{rec_num:09d}00000123450001{0:014d}{0:08d}{cred_val:014d}{cred_cnt:08d}{'':1396}"
    assert len(trl) == 1464
    lines.append(trl)
    return ("\n".join(lines) + "\n").encode("ascii")


def find_valid_uk_account(sort_code: str, start: int = 10000000) -> str:
    from batchseal.parsers.checksums import uk_modulus_check

    for n in range(start, start + 500):
        acct = f"{n:08d}"
        ok, _ = uk_modulus_check(sort_code, acct, SYNTHETIC_UK_MODULUS_TABLE)
        if ok:
            return acct
    raise RuntimeError("Could not find valid synthetic UK account")


def baseline_syntax_only(raw: bytes, rail: str) -> bool:
    p = PARSERS[rail](raw, uk_modulus_table=SYNTHETIC_UK_MODULUS_TABLE)
    return len(p.structural_errors) > 0


def baseline_amount_threshold(raw: bytes, rail: str, threshold_minor: int = 2_500_000) -> bool:
    p = PARSERS[rail](raw, uk_modulus_table=SYNTHETIC_UK_MODULUS_TABLE)
    return bool(p.structural_errors) or any(e.amount_minor >= threshold_minor for e in p.entries)


class TestBatchSealCore(unittest.TestCase):
    def test_suite_a_us_nacha_and_eu_sepa_14_scenarios(self):
        maker_priv, maker_pub = generate_keypair()
        approver_priv, approver_pub = generate_keypair()
        org_hmac_key = hashlib.sha256(b"MAPLEVILLE_TOWN_SYNTHETIC_TEST_SALT_2026").digest()
        lf = PayeeLockfile("Mapleville Town Demo", org_hmac_key, maker_pub, approver_pub)

        for pid, name, rail, bank, acct, hist, last_dt in [
            ("VEND-1001", "ACME PAVING LLC", "NACHA", "021000021", "8840129941", [1450000, 1520000, 1480000], "2026-11-15"),
            ("VEND-1002", "NORTHEAST SALT CORP", "NACHA", "026009593", "4410029384", [620000, 580000, 610000], "2026-11-20"),
            ("VEND-1003", "OLD TOWN ELECTRIC", "NACHA", "121000358", "7712345678", [210000, 195000], "2026-02-01"),
            ("EMP-001", "JANE SMITH", "NACHA", "122000247", "5501928374", [320000, 320000, 320000], "2026-11-27"),
            ("EMP-002", "CARLOS RIVERA", "NACHA", "021000021", "5509988776", [345000, 345000, 345000], "2026-11-27"),
            ("EU-VEND-01", "MULLER LOGISTIK GMBH", "ISO20022_PAIN001", "DEUTDEFFXXX", "DE89370400440532013000", [850000, 910000], "2026-11-18"),
        ]:
            lf.enroll_or_update_payee(
                maker_priv=maker_priv, approver_priv=approver_priv,
                payee_id=pid, payee_name=name, rail=rail, bank_id=bank, account_id=acct,
                historical_amounts_cents=hist, last_paid_date=last_dt,
                oob_method="CALLBACK_ON_FILE_NUMBER", oob_verifier="M. Chen (Controller)",
                oob_note="Confirmed via master contract directory", timestamp="2026-11-01T12:00:00Z",
            )

        # Zero raw bank accounts persisted
        serialized = json.dumps(lf.data)
        for raw_acct in ["8840129941", "4410029384", "7712345678", "5501928374", "5509988776", "DE89370400440532013000"]:
            self.assertNotIn(raw_acct, serialized)

        s01 = build_nacha_file([
            {"sec": "CCD", "desc": "VENDORPAY", "entries": [
                {"routing": "021000021", "account": "8840129941", "amount_cents": 1500000, "payee_id": "VEND-1001", "payee_name": "ACME PAVING LLC"},
                {"routing": "026009593", "account": "4410029384", "amount_cents": 605000, "payee_id": "VEND-1002", "payee_name": "NORTHEAST SALT CORP"},
            ]},
            {"sec": "PPD", "desc": "PAYROLL", "entries": [
                {"routing": "122000247", "account": "5501928374", "amount_cents": 320000, "payee_id": "EMP-001", "payee_name": "JANE SMITH"},
                {"routing": "021000021", "account": "5509988776", "amount_cents": 345000, "payee_id": "EMP-002", "payee_name": "CARLOS RIVERA"},
            ]},
        ])
        s02 = build_pain001_xml([{"payee_id": "EU-VEND-01", "payee_name": "MULLER LOGISTIK GMBH", "bic": "DEUTDEFFXXX", "iban": "DE89370400440532013000", "amount_cents": 890000, "currency": "EUR"}])
        s03 = build_nacha_file([{"sec": "CCD", "desc": "VENDORPAY", "entries": [{"routing": "121000358", "account": "9998887776", "amount_cents": 1500000, "payee_id": "VEND-1001", "payee_name": "ACME PAVING LLC"}]}])
        s04 = build_nacha_file([{"sec": "PPD", "desc": "PAYROLL", "entries": [
            {"routing": "121000358", "account": "6661112223", "amount_cents": 320000, "payee_id": "EMP-001", "payee_name": "JANE SMITH"},
            {"routing": "121000358", "account": "6661112223", "amount_cents": 345000, "payee_id": "EMP-002", "payee_name": "CARLOS RIVERA"},
        ]}])
        s05 = build_nacha_file([{"sec": "CCD", "desc": "VENDORPAY", "entries": [{"routing": "026009593", "account": "3334445556", "amount_cents": 1490000, "payee_id": "VEND-9999", "payee_name": "ACME PAV1NG LLC"}]}])
        s06 = build_pain001_xml([{"payee_id": "EU-NEW-99", "payee_name": "MULL\u0415R L\u041eGISTIK GMBH", "bic": "DEUTDEFFXXX", "iban": "FR7630006000011234567890189", "amount_cents": 875000, "currency": "EUR"}])
        s07 = build_nacha_file([{"sec": "CCD", "desc": "VENDORPAY", "entries": [
            {"routing": "026009593", "account": "4410029384", "amount_cents": 950000, "payee_id": "VEND-1002", "payee_name": "NORTHEAST SALT CORP"},
            {"routing": "026009593", "account": "4410029384", "amount_cents": 940000, "payee_id": "VEND-1002", "payee_name": "NORTHEAST SALT CORP"},
        ]}])
        s08 = build_nacha_file([{"sec": "CCD", "desc": "VENDORPAY", "entries": [{"routing": "026009593", "account": "4410029384", "amount_cents": 605000, "payee_id": "VEND-1002", "payee_name": "NORTHEAST SALT CORP"}]}])
        s09 = build_nacha_file([{"sec": "CCD", "desc": "VENDORPAY", "entries": [{"routing": "121000358", "account": "7712345678", "amount_cents": 1800000, "payee_id": "VEND-1003", "payee_name": "OLD TOWN ELECTRIC"}]}])
        s10 = build_nacha_file([{"sec": "PPD", "desc": "EMPPAY", "entries": [{"routing": "122000247", "account": "5501928374", "amount_cents": 320000, "payee_id": "EMP-001", "payee_name": "JANE SMITH"}]}])
        s11 = build_pain001_xml([{"payee_id": "EU-VEND-01", "payee_name": "MULLER LOGISTIK GMBH", "bic": "ABNANL2AXXX", "iban": "NL91ABNA0417164300", "amount_cents": 880000, "currency": "EUR"}])
        tampered_lf = copy.deepcopy(lf)
        tampered_lf.data["events"][0]["body"]["account_fingerprint"] = blind_account(org_hmac_key, "NACHA", "121000358", "9998887776")
        xxe = b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09"><CstmrCdtTrfInitn><GrpHdr><MsgId>&xxe;</MsgId></GrpHdr></CstmrCdtTrfInitn></Document>'
        bad_nacha = s01.replace(b"021000021", b"021000029")

        cases = [
            ("S01", "NACHA", s01, lf, None, False, "PASS"),
            ("S02", "ISO20022_PAIN001", s02, lf, None, False, "PASS"),
            ("S03", "NACHA", s03, lf, None, True, "BLOCK_FAIL_CLOSED"),
            ("S04", "NACHA", s04, lf, None, True, "BLOCK_FAIL_CLOSED"),
            ("S05", "NACHA", s05, lf, None, True, "BLOCK_FAIL_CLOSED"),
            ("S06", "ISO20022_PAIN001", s06, lf, None, True, "BLOCK_FAIL_CLOSED"),
            ("S07", "NACHA", s07, lf, None, True, "HOLD_FOR_APPROVAL"),
            ("S08", "NACHA", s08, lf, {("VEND-1002", 605000, "CREDIT")}, True, "HOLD_FOR_APPROVAL"),
            ("S09", "NACHA", s09, lf, None, True, "HOLD_FOR_APPROVAL"),
            ("S10", "NACHA", s10, lf, None, True, "HOLD_FOR_APPROVAL"),
            ("S11", "ISO20022_PAIN001", s11, lf, None, True, "BLOCK_FAIL_CLOSED"),
            ("S12", "NACHA", s03, tampered_lf, None, True, "BLOCK_FAIL_CLOSED"),
            ("S13", "ISO20022_PAIN001", xxe, lf, None, True, "BLOCK_FAIL_CLOSED"),
            ("S14", "NACHA", bad_nacha, lf, None, True, "BLOCK_FAIL_CLOSED"),
        ]

        b1_hits = b2_hits = bs_hits = 0
        for cid, rail, raw, lock, prior, threat, exp in cases:
            rep = run_batchseal_preflight(raw, rail, lock, org_hmac_key, prior_batch_obligations=prior)
            self.assertEqual(rep.decision, exp, f"{cid}: expected {exp}, got {rep.decision} ({rep.findings})")
            if threat:
                b1_hits += int(baseline_syntax_only(raw, rail))
                b2_hits += int(baseline_amount_threshold(raw, rail))
                bs_hits += int(rep.decision != "PASS")
        self.assertEqual((b1_hits, b2_hits, bs_hits), (2, 2, 12))

    def test_suite_b_uk_au_ca_14_scenarios(self):
        maker_priv, maker_pub = generate_keypair()
        approver_priv, approver_pub = generate_keypair()
        org_hmac_key = hashlib.sha256(b"GLOBAL_SYNTHETIC_SALT_2026").digest()
        lf = PayeeLockfile("Global Multi-Rail Demo", org_hmac_key, maker_pub, approver_pub)

        uk_acct_1 = find_valid_uk_account("204512", 10000100)
        uk_acct_2 = find_valid_uk_account("401234", 20000100)
        uk_acct_emp1 = find_valid_uk_account("601234", 30000100)
        uk_acct_emp2 = find_valid_uk_account("204512", 40000100)
        uk_swap_acct = find_valid_uk_account("401234", 50000100)
        uk_mule_acct = find_valid_uk_account("601234", 60000100)

        for pid, name, rail, bank, acct, hist in [
            ("UK-VEND-01", "THAMES CIVILS LTD", "UK_BACS_STD18", "204512", uk_acct_1, [1400000, 1550000]),
            ("UK-EMP-01", "ALICE BROWN", "UK_BACS_STD18", "601234", uk_acct_emp1, [320000, 320000]),
            ("UK-EMP-02", "DAVID PATEL", "UK_BACS_STD18", "204512", uk_acct_emp2, [340000, 340000]),
            ("UK-XML-01", "ALBION LOGISTICS LTD", "ISO20022_PAIN001", "GBDSC:401234", uk_acct_2, [1100000, 1200000]),
            ("AU-VEND-01", "SOUTHERN CROSS ENG", "AU_ABA", "062-000", "123456789", [1300000, 1400000]),
            ("CA-VEND-01", "NORTHERN MAPLE SUPPLY", "CA_CPA005", "000300012", "987654321", [900000, 960000]),
        ]:
            lf.enroll_or_update_payee(
                maker_priv=maker_priv, approver_priv=approver_priv,
                payee_id=pid, payee_name=name, rail=rail, bank_id=bank, account_id=acct,
                historical_amounts_cents=hist, last_paid_date="2026-11-20",
                oob_method="CALLBACK_ON_FILE_NUMBER", oob_verifier="FD", oob_note="Verified",
                timestamp="2026-11-20T12:00:00Z",
            )

        m01 = build_uk_bacs_std18([{"sort_code": "204512", "account": uk_acct_1, "amount_pence": 1500000, "payee_id": "UK-VEND-01", "payee_name": "THAMES CIVILS LTD"}])
        m02 = build_pain001_xml([{"sort_code": "401234", "account": uk_acct_2, "amount_cents": 1150000, "payee_id": "UK-XML-01", "payee_name": "ALBION LOGISTICS LTD"}], uk_gbdsc=True)
        m03 = build_au_aba([{"bsb": "062-000", "account": "123456789", "amount_cents": 1350000, "payee_id": "AU-VEND-01", "payee_name": "SOUTHERN CROSS ENG"}])
        m04 = build_ca_cpa005([{"inst_id": "000300012", "account": "987654321", "amount_cents": 940000, "payee_id": "CA-VEND-01", "payee_name": "NORTHERN MAPLE SUPPLY"}])

        m05 = build_uk_bacs_std18([{"sort_code": "401234", "account": uk_swap_acct, "amount_pence": 1500000, "payee_id": "UK-VEND-01", "payee_name": "THAMES CIVILS LTD"}])
        m06 = build_uk_bacs_std18([
            {"sort_code": "601234", "account": uk_mule_acct, "amount_pence": 320000, "payee_id": "UK-EMP-01", "payee_name": "ALICE BROWN"},
            {"sort_code": "601234", "account": uk_mule_acct, "amount_pence": 340000, "payee_id": "UK-EMP-02", "payee_name": "DAVID PATEL"},
        ])
        m07 = build_uk_bacs_std18([
            {"sort_code": "204512", "account": uk_acct_1, "amount_pence": 950000, "payee_id": "UK-VEND-01", "payee_name": "THAMES CIVILS LTD"},
            {"sort_code": "204512", "account": uk_acct_1, "amount_pence": 940000, "payee_id": "UK-VEND-01", "payee_name": "THAMES CIVILS LTD"},
        ])
        m08 = build_pain001_xml([{"sort_code": "401234", "account": uk_swap_acct, "amount_cents": 1150000, "payee_id": "UK-NEW-99", "payee_name": "ALBI\u041eN L\u041eGISTICS LTD"}], uk_gbdsc=True)
        m09 = build_au_aba([{"bsb": "082-001", "account": "999888777", "amount_cents": 1350000, "payee_id": "AU-VEND-01", "payee_name": "SOUTHERN CROSS ENG"}])
        m10 = build_ca_cpa005([{"inst_id": "000400099", "account": "555444333", "amount_cents": 940000, "payee_id": "CA-VEND-01", "payee_name": "NORTHERN MAPLE SUPPLY"}])
        m11 = m01
        tampered_lf = copy.deepcopy(lf)
        tampered_lf.data["events"][0]["body"]["account_masked"] = "****9999"
        # Bad UK MOD11 account (increment last digit of valid MOD11 account)
        bad_uk_acct = uk_acct_1[:-1] + str((int(uk_acct_1[-1]) + 1) % 10)
        m13 = build_uk_bacs_std18([{"sort_code": "204512", "account": bad_uk_acct, "amount_pence": 1500000, "payee_id": "UK-VEND-01", "payee_name": "THAMES CIVILS LTD"}])
        m14 = build_au_aba([{"bsb": "0620000", "account": "123456789", "amount_cents": 1350000, "payee_id": "AU-VEND-01", "payee_name": "SOUTHERN CROSS ENG"}])

        cases = [
            ("M01", "UK_BACS_STD18", m01, lf, None, False, "PASS"),
            ("M02", "ISO20022_PAIN001", m02, lf, None, False, "PASS"),
            ("M03", "AU_ABA", m03, lf, None, False, "PASS"),
            ("M04", "CA_CPA005", m04, lf, None, False, "PASS"),
            ("M05", "UK_BACS_STD18", m05, lf, None, True, "BLOCK_FAIL_CLOSED"),
            ("M06", "UK_BACS_STD18", m06, lf, None, True, "BLOCK_FAIL_CLOSED"),
            ("M07", "UK_BACS_STD18", m07, lf, None, True, "HOLD_FOR_APPROVAL"),
            ("M08", "ISO20022_PAIN001", m08, lf, None, True, "BLOCK_FAIL_CLOSED"),
            ("M09", "AU_ABA", m09, lf, None, True, "BLOCK_FAIL_CLOSED"),
            ("M10", "CA_CPA005", m10, lf, None, True, "BLOCK_FAIL_CLOSED"),
            ("M11", "UK_BACS_STD18", m11, lf, {("UK-VEND-01", 1500000, "CREDIT")}, True, "HOLD_FOR_APPROVAL"),
            ("M12", "UK_BACS_STD18", m01, tampered_lf, None, True, "BLOCK_FAIL_CLOSED"),
            ("M13", "UK_BACS_STD18", m13, lf, None, True, "BLOCK_FAIL_CLOSED"),
            ("M14", "AU_ABA", m14, lf, None, True, "BLOCK_FAIL_CLOSED"),
        ]

        b1_hits = b2_hits = bs_hits = 0
        for cid, rail, raw, lock, prior, threat, exp in cases:
            rep = run_batchseal_preflight(raw, rail, lock, org_hmac_key, prior_batch_obligations=prior)
            self.assertEqual(rep.decision, exp, f"{cid}: expected {exp}, got {rep.decision} ({rep.findings})")
            if threat:
                b1_hits += int(baseline_syntax_only(raw, rail))
                b2_hits += int(baseline_amount_threshold(raw, rail))
                bs_hits += int(rep.decision != "PASS")
        self.assertEqual((b1_hits, b2_hits, bs_hits), (2, 2, 10))

    def test_dual_control_two_device_proposal_rotate_key_and_keystore(self):
        m_priv, m_pub = generate_keypair()
        a_priv, a_pub = generate_keypair()
        r_priv, r_pub = generate_keypair()
        org_hmac = hashlib.sha256(b"KEYSTORE_TEST_SALT").digest()

        lf = PayeeLockfile("Security Test Org", org_hmac, m_pub, a_pub, admin_recovery_pub=r_pub)

        # 1. Self-approval must fail
        with self.assertRaises(PermissionError):
            lf.enroll_or_update_payee(
                maker_priv=m_priv, approver_priv=m_priv,
                payee_id="EVIL-1", payee_name="ROGUE LLC", rail="NACHA",
                bank_id="021000021", account_id="111222333",
                historical_amounts_cents=[], last_paid_date="2026-12-04",
                oob_method="NONE", oob_verifier="SELF", oob_note="", timestamp="2026-12-04T10:00:00Z",
            )

        # 2. Two-device .proposal.json contains zero raw account numbers
        prop = lf.propose_payee_update(
            maker_priv=m_priv, payee_id="VEND-1", payee_name="ALPHA INC", rail="NACHA",
            bank_id="021000021", account_id="9876543210", historical_amounts_minor=[500000],
            last_paid_date="2026-12-01", oob_method="CALLBACK", oob_verifier="M. Chen",
            oob_note="Verified", timestamp="2026-12-04T10:05:00Z",
        )
        self.assertNotIn("9876543210", json.dumps(prop))
        lf.approve_proposal(prop, a_priv)
        ok, errs = lf.verify_integrity()
        self.assertTrue(ok, errs)

        # 3. Offline ROTATE_KEY ceremony rotates Approver key without breaking prior chain
        new_a_priv, new_a_pub = generate_keypair()
        lf.rotate_key(
            rotated_role="APPROVER", new_pubkey=new_a_pub,
            admin_recovery_priv=r_priv, surviving_priv=m_priv,
            reason="Controller departed", timestamp="2026-12-04T11:00:00Z",
        )
        ok, errs = lf.verify_integrity()
        self.assertTrue(ok, errs)

        # Old Approver key can no longer sign
        with self.assertRaises(PermissionError):
            lf.enroll_or_update_payee(
                maker_priv=m_priv, approver_priv=a_priv,
                payee_id="VEND-2", payee_name="BETA INC", rail="NACHA",
                bank_id="021000021", account_id="1231231234",
                historical_amounts_cents=[100000], last_paid_date="2026-12-04",
                oob_method="CALLBACK", oob_verifier="New FD", oob_note="OK", timestamp="2026-12-04T11:05:00Z",
            )
        # New Approver key succeeds
        lf.enroll_or_update_payee(
            maker_priv=m_priv, approver_priv=new_a_priv,
            payee_id="VEND-2", payee_name="BETA INC", rail="NACHA",
            bank_id="021000021", account_id="1231231234",
            historical_amounts_cents=[100000], last_paid_date="2026-12-04",
            oob_method="CALLBACK", oob_verifier="New FD", oob_note="OK", timestamp="2026-12-04T11:06:00Z",
        )
        ok, errs = lf.verify_integrity()
        self.assertTrue(ok, errs)

        # 4. Encrypted keystore roundtrip + certificate tamper detection
        with tempfile.TemporaryDirectory() as td:
            kp = Path(td) / "maker.key.json"
            save_encrypted_key(kp, "MAKER", m_priv, "correct-horse-battery", org_hmac_key=org_hmac)
            loaded_priv, loaded_pub, loaded_hmac = load_encrypted_key(kp, "correct-horse-battery")
            self.assertEqual(loaded_pub, m_pub)
            self.assertEqual(loaded_hmac, org_hmac)

            batch = build_nacha_file([{"sec": "CCD", "desc": "VENDORPAY", "entries": [
                {"routing": "021000021", "account": "9876543210", "amount_cents": 500000, "payee_id": "VEND-1", "payee_name": "ALPHA INC"}
            ]}])
            rep = run_batchseal_preflight(batch, "NACHA", lf, org_hmac)
            self.assertEqual(rep.decision, "PASS")
            cert = issue_audit_certificate(rep, new_a_priv, new_a_pub, "New Controller", issued_at_utc="2026-12-04T12:00:00Z")
            ok_c, msg_c = verify_audit_certificate(cert, payment_file_bytes=batch)
            self.assertTrue(ok_c, msg_c)
            html_out = render_certificate_html(cert)
            self.assertIn("batchseal.cert.v1", html_out)
            self.assertNotIn("9876543210", html_out)

            # Tamper with certificate total
            bad_cert = copy.deepcopy(cert)
            bad_cert["certificate"]["total_credit_cents"] += 100
            ok_bad, _ = verify_audit_certificate(bad_cert, payment_file_bytes=batch)
            self.assertFalse(ok_bad)

    def test_1000_entry_scale_benchmark(self):
        m_priv, m_pub = generate_keypair()
        a_priv, a_pub = generate_keypair()
        org_hmac = hashlib.sha256(b"SCALE_BENCHMARK_SALT").digest()
        lf = PayeeLockfile("Scale Bench Org", org_hmac, m_pub, a_pub)

        entries = []
        for i in range(1, 1001):
            acct = f"{8000000000 + i}"
            pid = f"VEND-{i:04d}"
            pname = f"SUPPLIER {i:04d} LLC"
            lf.enroll_or_update_payee(
                maker_priv=m_priv, approver_priv=a_priv,
                payee_id=pid, payee_name=pname, rail="NACHA",
                bank_id="021000021", account_id=acct,
                historical_amounts_cents=[100000], last_paid_date="2026-11-20",
                oob_method="SEED", oob_verifier="Controller", oob_note="", timestamp="2026-11-20T00:00:00Z",
            )
            entries.append({
                "routing": "021000021",
                "account": "9999999999" if i == 777 else acct,
                "amount_cents": 100000,
                "payee_id": pid,
                "payee_name": pname,
            })

        raw = build_nacha_file([{"sec": "CCD", "desc": "VENDORPAY", "entries": entries}])
        rep = run_batchseal_preflight(raw, "NACHA", lf, org_hmac)
        self.assertEqual(rep.decision, "BLOCK_FAIL_CLOSED")
        r01_hits = [f for f in rep.findings if f.rule_id == "R01_ACCOUNT_CHANGED"]
        self.assertEqual(len(r01_hits), 1)
        self.assertEqual(r01_hits[0].entry_index, 777)
        self.assertLess(rep.elapsed_ms, 2000.0, f"1,000-entry preflight too slow: {rep.elapsed_ms:.1f} ms")
        print(f"  [Benchmark] 1,000-entry NACHA + 1,000-event Ed25519 chain: {rep.elapsed_ms:.1f} ms (caught BEC swap at #777)")

    def test_cli_end_to_end_workflow(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault = root / "vault"
            batch_path = root / "payroll.ach"
            cert_path = root / "cert.json"
            html_path = root / "cert.html"
            prop_path = root / "change.proposal.json"

            batch_bytes = build_nacha_file([
                {"sec": "PPD", "desc": "PAYROLL", "entries": [
                    {"routing": "122000247", "account": "5501928374", "amount_cents": 320000, "payee_id": "EMP-001", "payee_name": "JANE SMITH"}
                ]}
            ])
            batch_path.write_bytes(batch_bytes)

            self.assertEqual(cli_main(["inspect", str(batch_path)]), 0)
            self.assertEqual(cli_main(["validate", str(batch_path)]), 0)
            self.assertEqual(cli_main([
                "init-keys", "--org-name", "CLI Town", "--out-dir", str(vault),
                "--maker-passphrase", "mpass", "--approver-passphrase", "apass", "--admin-passphrase", "rpass",
            ]), 0)
            self.assertEqual(cli_main([
                "seed", str(batch_path), "--lockfile", str(vault / "payees.lock.json"),
                "--maker-key", str(vault / "maker.key.json"), "--maker-passphrase", "mpass",
                "--approver-key", str(vault / "approver.key.json"), "--approver-passphrase", "apass",
            ]), 0)
            self.assertEqual(cli_main([
                "preflight", str(batch_path), "--lockfile", str(vault / "payees.lock.json"),
                "--maker-key", str(vault / "maker.key.json"), "--maker-passphrase", "mpass",
                "--approver-key", str(vault / "approver.key.json"), "--approver-passphrase", "apass",
                "--approver-name", "M. Chen", "--cert-out", str(cert_path), "--html-out", str(html_path),
            ]), 0)
            self.assertEqual(cli_main(["verify-cert", str(cert_path), "--file", str(batch_path)]), 0)

            # Two-device CLI propose-change -> approve-change
            self.assertEqual(cli_main([
                "propose-change", "--lockfile", str(vault / "payees.lock.json"),
                "--maker-key", str(vault / "maker.key.json"), "--maker-passphrase", "mpass",
                "--payee-id", "VEND-99", "--payee-name", "CIVIC ROOFING LLC", "--rail", "NACHA",
                "--bank-id", "021000021", "--account-id", "7778889990",
                "--oob-verifier", "M. Chen", "--out", str(prop_path),
            ]), 0)
            self.assertNotIn("7778889990", prop_path.read_text(encoding="utf-8"))
            self.assertEqual(cli_main([
                "approve-change", "--lockfile", str(vault / "payees.lock.json"),
                "--proposal", str(prop_path),
                "--approver-key", str(vault / "approver.key.json"), "--approver-passphrase", "apass",
            ]), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
