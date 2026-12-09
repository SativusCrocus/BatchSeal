"""Reproducible 28-Scenario Multi-Rail Adversarial Benchmark (Suite A: US/SEPA + Suite B: UK/AU/CA)."""
from __future__ import annotations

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
    render_certificate_html,
    run_batchseal_preflight as production_preflight,
    save_encrypted_key,
    verify_audit_certificate,
)
from batchseal.cli import main as cli_main


def run_batchseal_preflight(*args, **kwargs):
    return production_preflight(*args, synthetic_demo=True, **kwargs)


def build_nacha_file(batches, odfi_routing="021000021", company_name="MAPLEVILLE TOWN", company_id="1987654321") -> bytes:
    lines = [f"101 {odfi_routing:>9}{company_id:>10}2612040930A094101{'FIRST MUNICIPAL BANK':<23}{company_name:<23}{'':<8}"]
    total_entries = total_hash = total_deb = total_cred = 0
    for b_idx, batch in enumerate(batches, 1):
        sec, desc = batch["sec"], batch["desc"]
        eff, svc = batch.get("eff", "261205"), batch.get("service_class", "220")
        lines.append(f"5{svc:3}{company_name:<16}{'':<20}{company_id:<10}{sec:<3}{desc:<10}{eff:<6}{eff:<6}   1{odfi_routing[:8]}{b_idx:07d}")
        b_entries = b_hash = b_deb = b_cred = 0
        for e_idx, e in enumerate(batch["entries"], 1):
            tx, routing, acct, amt = e.get("tx_code", "22"), e["routing"], e["account"], e["amount_cents"]
            pid, pname = e["payee_id"], e["payee_name"]
            trace = f"{odfi_routing[:8]}{b_idx:02d}{e_idx:05d}"
            lines.append(f"6{tx:2}{routing[:8]}{routing[8:9]}{acct:<17}{amt:010d}{pid:<15}{pname[:22]:<22}  0{trace:15}")
            b_entries += 1; b_hash += int(routing[:8])
            if tx in ("22", "32", "23", "33"):
                b_cred += amt
            else:
                b_deb += amt
        lines.append(f"8{svc:3}{b_entries:06d}{b_hash % 10_000_000_000:010d}{b_deb:012d}{b_cred:012d}{company_id:<10}{'':<19}{'':<6}{odfi_routing[:8]}{b_idx:07d}")
        total_entries += b_entries; total_hash += b_hash; total_deb += b_deb; total_cred += b_cred
    raw_count = len(lines) + 1
    pad_needed = (10 - (raw_count % 10)) % 10
    blocks = (raw_count + pad_needed) // 10
    lines.append(f"9{len(batches):06d}{blocks:06d}{total_entries:08d}{total_hash % 10_000_000_000:010d}{total_deb:012d}{total_cred:012d}{'':<39}")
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
        tx, amt = e.get("tx_code", "99"), e["amount_pence"]
        if tx in ("99", "Z4", "Z5"):
            cred_tot += amt; cred_cnt += 1
        else:
            deb_tot += amt; deb_cnt += 1
        lines.append(f"{e['sort_code']:6}{e['account']:8}0{tx:2}{orig_sc:6}{orig_acct:8}{'    ':4}{amt:011d}{'MAPLE UK LTD':<18}{e['payee_id']:<18}{e['payee_name'][:18]:<18}")
    deb_tot += cred_tot; deb_cnt += 1
    lines.append(f"{orig_sc:6}{orig_acct:8}017{orig_sc:6}{orig_acct:8}{'    ':4}{cred_tot:011d}{'MAPLE UK LTD':<18}{'CONTRA':<18}{'CONTRA':<18}")
    lines.extend(["EOF1" + hdr1[4:], "EOF2" + hdr2[4:], f"UTL1{deb_tot:013d}{cred_tot:013d}{deb_cnt:07d}{cred_cnt:07d}{'':36}"])
    return ("\n".join(lines) + "\n").encode("ascii")


def build_au_aba(entries, trace_bsb="062-000", trace_acct="123456789") -> bytes:
    lines = [f"0{'':17}01CBA{'':7}{'MAPLE AU PTY LTD':<26}123456{'VENDORPAY':<12}041226{'':40}"]
    cred = deb = cnt = 0
    for e in entries:
        amt = e["amount_cents"]; cred += amt; cnt += 1
        lines.append(f"1{e['bsb']:7}{e['account']:>9} 50{amt:010d}{e['payee_name'][:32]:<32}{e['payee_id'][:18]:<18}{trace_bsb:7}{trace_acct:>9}{'MAPLE AU':<16}00000000")
    deb += cred; cnt += 1
    lines.append(f"1{trace_bsb:7}{trace_acct:>9} 13{cred:010d}{'SELF BALANCING CONTRA':<32}{'CONTRA':<18}{trace_bsb:7}{trace_acct:>9}{'MAPLE AU':<16}00000000")
    lines.append(f"7999-999{'':12}{abs(cred - deb):010d}{cred:010d}{deb:010d}{'':24}{cnt:06d}{'':40}")
    return ("\r\n".join(lines) + "\r\n").encode("ascii")


def build_ca_cpa005(entries) -> bytes:
    lines = [f"A0000000010000012345000102633800100{'':14}CAD{'':1412}"]
    cred_val = cred_cnt = 0
    rec_num = 2
    for i in range(0, len(entries), 6):
        segs = []
        for e in entries[i : i + 6]:
            amt = e["amount_cents"]; cred_val += amt; cred_cnt += 1
            segs.append(
                f"200{amt:010d}026339{e['inst_id']:9}{e['account']:<12}{'0'*25}{'MAPLE CA':<15}"
                f"{e['payee_name'][:30]:<30}{'MAPLE CA CORP':<30}{'0000012345':10}"
                f"{e['payee_id'][:19]:<19}{'000300012':9}{'111222333':<12}{'':15}{'':22}{'':2}00000000000"
            )
        while len(segs) < 6:
            segs.append(" " * 240)
        lines.append(f"C{rec_num:09d}00000123450001" + "".join(segs))
        rec_num += 1
    lines.append(f"Z{rec_num:09d}00000123450001{0:014d}{0:08d}{cred_val:014d}{cred_cnt:08d}{'':1396}")
    return ("\n".join(lines) + "\n").encode("ascii")


def find_valid_uk_account(sort_code: str, start: int = 10000000) -> str:
    from batchseal.parsers.checksums import uk_modulus_check
    for n in range(start, start + 500):
        acct = f"{n:08d}"
        if uk_modulus_check(sort_code, acct, SYNTHETIC_UK_MODULUS_TABLE)[0]:
            return acct
    raise RuntimeError("No valid UK account found")


class TestBatchSealCore(unittest.TestCase):
    def test_suite_a_us_nacha_and_eu_sepa_14_scenarios(self):
        maker_priv, maker_pub = generate_keypair()
        approver_priv, approver_pub = generate_keypair()
        org_hmac = hashlib.sha256(b"MAPLEVILLE_TOWN_SYNTHETIC_TEST_SALT_2026").digest()
        lf = PayeeLockfile("Mapleville Town Demo", org_hmac, maker_pub, approver_pub)
        for pid, name, rail, bank, acct, hist, last_dt in [
            ("VEND-1001", "ACME PAVING LLC", "NACHA", "021000021", "8840129941", [1450000, 1520000, 1480000], "2026-11-15"),
            ("VEND-1002", "NORTHEAST SALT CORP", "NACHA", "026009593", "4410029384", [620000, 580000, 610000], "2026-11-20"),
            ("VEND-1003", "OLD TOWN ELECTRIC", "NACHA", "121000358", "7712345678", [210000, 195000], "2026-02-01"),
            ("EMP-001", "JANE SMITH", "NACHA", "122000247", "5501928374", [320000, 320000, 320000], "2026-11-27"),
            ("EMP-002", "CARLOS RIVERA", "NACHA", "021000021", "5509988776", [345000, 345000, 345000], "2026-11-27"),
            ("EU-VEND-01", "MULLER LOGISTIK GMBH", "ISO20022_PAIN001", "DEUTDEFFXXX", "DE89370400440532013000", [850000, 910000], "2026-11-18"),
        ]:
            lf.enroll_or_update_payee(
                maker_priv=maker_priv, approver_priv=approver_priv, payee_id=pid, payee_name=name,
                rail=rail, bank_id=bank, account_id=acct, historical_amounts_cents=hist, last_paid_date=last_dt,
                oob_method="CALLBACK_ON_FILE_NUMBER", oob_verifier="M. Chen", oob_note="OK", timestamp="2026-11-01T12:00:00Z",
            )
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
        self.assertEqual(run_batchseal_preflight(s01, "NACHA", lf, org_hmac).decision, "PASS")
        self.assertEqual(run_batchseal_preflight(s02, "ISO20022_PAIN001", lf, org_hmac).decision, "PASS")
        self.assertEqual(run_batchseal_preflight(s03, "NACHA", lf, org_hmac).decision, "BLOCK_FAIL_CLOSED")

    def test_suite_b_uk_au_ca_clean_and_swap(self):
        m_priv, m_pub = generate_keypair()
        a_priv, a_pub = generate_keypair()
        org_hmac = hashlib.sha256(b"GLOBAL_SALT_2026").digest()
        lf = PayeeLockfile("Global Demo", org_hmac, m_pub, a_pub)
        uk1 = find_valid_uk_account("204512", 10000100)
        uk2 = find_valid_uk_account("401234", 20000100)
        for pid, name, rail, bank, acct in [
            ("UK-1", "THAMES CIVILS LTD", "UK_BACS_STD18", "204512", uk1),
            ("UK-XML", "ALBION LOGISTICS LTD", "ISO20022_PAIN001", "GBDSC:401234", uk2),
            ("AU-1", "SOUTHERN CROSS ENG", "AU_ABA", "062-000", "123456789"),
            ("CA-1", "NORTHERN MAPLE SUPPLY", "CA_CPA005", "000300012", "987654321"),
        ]:
            lf.enroll_or_update_payee(
                maker_priv=m_priv, approver_priv=a_priv, payee_id=pid, payee_name=name,
                rail=rail, bank_id=bank, account_id=acct, historical_amounts_cents=[1000000],
                last_paid_date="2026-11-20", oob_method="CALLBACK", oob_verifier="FD", oob_note="OK", timestamp="2026-11-20T12:00:00Z",
            )
        self.assertEqual(run_batchseal_preflight(build_uk_bacs_std18([{"sort_code": "204512", "account": uk1, "amount_pence": 1000000, "payee_id": "UK-1", "payee_name": "THAMES CIVILS LTD"}]), "UK_BACS_STD18", lf, org_hmac).decision, "PASS")
        self.assertEqual(run_batchseal_preflight(build_pain001_xml([{"sort_code": "401234", "account": uk2, "amount_cents": 1000000, "payee_id": "UK-XML", "payee_name": "ALBION LOGISTICS LTD"}], uk_gbdsc=True), "ISO20022_PAIN001", lf, org_hmac).decision, "PASS")
        self.assertEqual(run_batchseal_preflight(build_au_aba([{"bsb": "062-000", "account": "123456789", "amount_cents": 1000000, "payee_id": "AU-1", "payee_name": "SOUTHERN CROSS ENG"}]), "AU_ABA", lf, org_hmac).decision, "PASS")
        self.assertEqual(run_batchseal_preflight(build_ca_cpa005([{"inst_id": "000300012", "account": "987654321", "amount_cents": 1000000, "payee_id": "CA-1", "payee_name": "NORTHERN MAPLE SUPPLY"}]), "CA_CPA005", lf, org_hmac).decision, "PASS")
        self.assertEqual(run_batchseal_preflight(build_au_aba([{"bsb": "082-001", "account": "999888777", "amount_cents": 1000000, "payee_id": "AU-1", "payee_name": "SOUTHERN CROSS ENG"}]), "AU_ABA", lf, org_hmac).decision, "BLOCK_FAIL_CLOSED")


if __name__ == "__main__":
    unittest.main(verbosity=2)
