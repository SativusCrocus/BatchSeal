"""100% Localhost-Only Pro Desktop Web UI (zero cloud calls, zero CDN dependencies, 127.0.0.1-bound)."""
from __future__ import annotations

import base64
import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import secrets
import re
import threading
from pathlib import Path
from typing import Any, Dict, Tuple

from batchseal.audit.certificate import issue_audit_certificate, render_certificate_html, verify_audit_certificate
from batchseal.audit.pack import export_annual_compliance_pack
from batchseal.crypto.keystore import load_encrypted_key, save_encrypted_key
from batchseal.crypto.primitives import generate_keypair, mask_account
from batchseal.engine.lockfile import PayeeLockfile
from batchseal.engine.preflight import run_batchseal_preflight
from batchseal.storage import atomic_json, atomic_bytes
from batchseal.parsers import PARSERS, auto_detect_rail, load_valacdos_table

LOCAL_UI_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>BatchSeal Local Pro — Air-Gapped Pre-Flight Gate</title>
<style>
  :root { --bg: #f8fafc; --card: #ffffff; --ink: #0f172a; --muted: #475569; --border: #cbd5e1; --teal: #0f766e; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--ink); line-height: 1.5; }
  header { background: var(--ink); color: #fff; padding: 18px 28px; display: flex; justify-content: space-between; align-items: center; }
  header h1 { margin: 0; font-size: 19px; }
  .badge { font-family: ui-monospace, monospace; font-size: 12px; background: #1e293b; color: #5eead4; padding: 4px 10px; border-radius: 4px; }
  nav { background: #fff; border-bottom: 1px solid var(--border); padding: 0 28px; display: flex; gap: 20px; }
  nav button { background: none; border: none; border-bottom: 2px solid transparent; padding: 12px 4px; font-size: 14px; font-weight: 600; color: var(--muted); cursor: pointer; }
  nav button.active { color: var(--teal); border-bottom-color: var(--teal); }
  main { max-width: 960px; margin: 28px auto; padding: 0 20px 60px; }
  .panel { display: none; background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 24px; }
  .panel.active { display: block; }
  .row { display: grid; grid-template-columns: repeat(2, 1fr); gap: 14px; margin-bottom: 14px; }
  label { display: block; font-size: 12.5px; font-weight: 600; color: #334155; margin-bottom: 4px; }
  input, select { width: 100%; padding: 8px 10px; border: 1px solid var(--border); border-radius: 5px; font-size: 14px; }
  button.primary { background: var(--teal); color: #fff; border: none; padding: 10px 18px; border-radius: 5px; font-size: 14px; font-weight: 600; cursor: pointer; }
  pre { background: #0f172a; color: #e2e8f0; padding: 14px; border-radius: 6px; overflow-x: auto; font-size: 12.5px; margin-top: 16px; min-height: 48px; }
</style>
</head>
<body>
<header><h1>BatchSeal Local Pro</h1><span class="badge">127.0.0.1 LOCAL-ONLY &middot; ZERO CLOUD EGRESS</span></header>
<nav>
  <button class="active" onclick="showTab('preflight', this)">1. Pre-Flight Gate</button>
  <button onclick="showTab('vault', this)">2. Keys &amp; 15-Min Seed</button>
  <button onclick="showTab('dual', this)">3. Two-Device Approval</button>
  <button onclick="showTab('audit', this)">4. Annual Compliance Pack</button>
</nav>
<main>
  <section id="tab-preflight" class="panel active">
    <h2>Cryptographic Pre-Flight Verification</h2>
    <div class="row">
      <div><label>Payment Batch File</label><input type="file" id="pf-file"></div>
      <div><label>Rail</label><select id="pf-rail"><option value="">Auto-detect</option><option>NACHA</option><option>UK_BACS_STD18</option><option>ISO20022_PAIN001</option><option>AU_ABA</option><option>CA_CPA005</option><option>UK_CSV_NATWEST_BANKLINE</option><option>UK_CSV_BARCLAYS_NET</option><option>UK_CSV_LLOYDS</option><option>UK_CSV_HSBCNET</option><option>UK_CSV_SANTANDER</option></select></div>
    </div>
    <div class="row">
      <div><label>Lockfile Path</label><input id="pf-lockfile" placeholder="./vault/payees.lock.json"></div>
      <div><label>Maker Keystore Path</label><input id="pf-mkey" placeholder="./vault/maker.key.json"></div>
    </div>
    <div class="row">
      <div><label>Maker Passphrase</label><input type="password" id="pf-mpass"></div>
      <div><label>Reviewed trust checkpoint (optional; otherwise synthetic only)</label><input type="file" id="pf-checkpoint" accept=".json"></div>
    </div>
    <button class="primary" onclick="runInspect()">Stateless Inspect</button>
    <button class="primary" style="margin-left:8px;background:#1d4ed8" onclick="runPreflight()">Run 10-Rule Pre-Flight</button>
    <pre id="pf-out">Ready. Zero bytes leave this machine.</pre>
  </section>
  <section id="tab-vault" class="panel">
    <h2>Initialize Keystores &amp; 15-Min Lockfile Seed</h2>
    <div class="row">
      <div><label>Organization Name</label><input id="vk-org" value="Mapleville Town"></div>
      <div><label>Vault Directory</label><input id="vk-dir" value="./vault"></div>
    </div>
    <div class="row">
      <div><label>Maker Passphrase</label><input type="password" id="vk-mpass"></div>
      <div><label>Approver Passphrase</label><input type="password" id="vk-apass"></div>
    </div>
    <div class="row">
      <div><label>Admin Recovery Passphrase</label><input type="password" id="vk-rpass"></div>
      <div><label>Last Verified Batch</label><input type="file" id="vk-seedfile"></div>
    </div>
    <button class="primary" onclick="runInitKeys()">Initialize Vault Keys</button>
    <button class="primary" style="margin-left:8px;background:#1d4ed8" onclick="runSeed()">Seed Lockfile</button>
    <pre id="vk-out">Ready.</pre>
  </section>
  <section id="tab-dual" class="panel">
    <h2>Two-Device Maker / Approver Ceremony (.proposal.json)</h2>
    <div class="row">
      <div><label>Payee ID</label><input id="dp-pid" placeholder="VEND-1001"></div>
      <div><label>Payee Legal Name</label><input id="dp-name" placeholder="ACME PAVING LLC"></div>
    </div>
    <div class="row">
      <div><label>Bank ID</label><input id="dp-bank" placeholder="021000021"></div>
      <div><label>Account Number / IBAN</label><input id="dp-acct" placeholder="8840129941"></div>
    </div>
    <div class="row">
      <div><label>Callback Verifier</label><input id="dp-verifier" placeholder="M. Chen (Controller)"></div>
      <div><label>Proposal File Path</label><input id="dp-out" value="./change.proposal.json"></div>
    </div>
    <button class="primary" onclick="runPropose()">Maker: Create .proposal.json</button>
    <button class="primary" style="margin-left:8px;background:#1d4ed8" onclick="runApprove()">Approver: Countersign</button>
    <pre id="dp-out-log">Ready.</pre>
  </section>
  <section id="tab-audit" class="panel">
    <h2>Export Signed Annual Compliance Pack</h2>
    <div class="row">
      <div><label>Lockfile Path</label><input id="au-lock" value="./vault/payees.lock.json"></div>
      <div><label>Certificates Directory</label><input id="au-certs" value="./certs"></div>
    </div>
    <div class="row">
      <div><label>Output Pack (.zip)</label><input id="au-zip" value="./annual-compliance-pack-2026.zip"></div>
      <div><label>Audit Period</label><input id="au-period" value="FY2026"></div>
    </div>
    <button class="primary" onclick="runExportPack()">Export Signed Pack</button>
    <pre id="au-out">Ready.</pre>
  </section>
</main>
<script>
function showTab(id, btn){document.querySelectorAll('.panel').forEach(p=>p.classList.remove('active'));document.querySelectorAll('nav button').forEach(b=>b.classList.remove('active'));document.getElementById('tab-'+id).classList.add('active');btn.classList.add('active');}
async function readFileB64(id){const f=document.getElementById(id).files[0];if(!f)return null;const buf=await f.arrayBuffer();let s='';new Uint8Array(buf).forEach(b=>s+=String.fromCharCode(b));return btoa(s);}
async function postJSON(u,b){const r=await fetch(u,{method:'POST',headers:{'Content-Type':'application/json','X-BatchSeal-Token':'__BATCHSEAL_SESSION_TOKEN__'},body:JSON.stringify(b)});return await r.json();}
async function runInspect(){const b64=await readFileB64('pf-file');if(!b64)return;document.getElementById('pf-out').textContent=JSON.stringify(await postJSON('/api/inspect',{file_b64:b64,rail:document.getElementById('pf-rail').value||null}),null,2);}
async function runPreflight(){const b64=await readFileB64('pf-file');if(!b64)return;document.getElementById('pf-out').textContent=JSON.stringify(await postJSON('/api/preflight',{file_b64:b64,rail:document.getElementById('pf-rail').value||null,lockfile:document.getElementById('pf-lockfile').value,maker_key:document.getElementById('pf-mkey').value,maker_passphrase:document.getElementById('pf-mpass').value,trust_checkpoint:document.getElementById('pf-checkpoint').files[0]?JSON.parse(await document.getElementById('pf-checkpoint').files[0].text()):null}),null,2);}
async function runInitKeys(){document.getElementById('vk-out').textContent=JSON.stringify(await postJSON('/api/init-keys',{org_name:document.getElementById('vk-org').value,out_dir:document.getElementById('vk-dir').value,maker_passphrase:document.getElementById('vk-mpass').value,approver_passphrase:document.getElementById('vk-apass').value,admin_passphrase:document.getElementById('vk-rpass').value}),null,2);}
async function runSeed(){const b64=await readFileB64('vk-seedfile');if(!b64)return;const d=document.getElementById('vk-dir').value;document.getElementById('vk-out').textContent=JSON.stringify(await postJSON('/api/seed',{file_b64:b64,rail:document.getElementById('pf-rail').value||null,lockfile:d+'/payees.lock.json',maker_key:d+'/maker.key.json',maker_passphrase:document.getElementById('vk-mpass').value,approver_key:d+'/approver.key.json',approver_passphrase:document.getElementById('vk-apass').value}),null,2);}
async function runPropose(){const d=document.getElementById('vk-dir').value;document.getElementById('dp-out-log').textContent=JSON.stringify(await postJSON('/api/propose',{lockfile:d+'/payees.lock.json',maker_key:d+'/maker.key.json',maker_passphrase:document.getElementById('vk-mpass').value,payee_id:document.getElementById('dp-pid').value,payee_name:document.getElementById('dp-name').value,rail:document.getElementById('pf-rail').value||'NACHA',bank_id:document.getElementById('dp-bank').value,account_id:document.getElementById('dp-acct').value,oob_verifier:document.getElementById('dp-verifier').value,out:document.getElementById('dp-out').value}),null,2);}
async function runApprove(){const d=document.getElementById('vk-dir').value;document.getElementById('dp-out-log').textContent=JSON.stringify(await postJSON('/api/approve',{lockfile:d+'/payees.lock.json',proposal:document.getElementById('dp-out').value,approver_key:d+'/approver.key.json',approver_passphrase:document.getElementById('vk-apass').value}),null,2);}
async function runExportPack(){const d=document.getElementById('vk-dir').value;document.getElementById('au-out').textContent=JSON.stringify(await postJSON('/api/export-pack',{lockfile:document.getElementById('au-lock').value,certs_dir:document.getElementById('au-certs').value,out_zip:document.getElementById('au-zip').value,audit_period:document.getElementById('au-period').value,approver_key:d+'/approver.key.json',approver_passphrase:document.getElementById('vk-apass').value}),null,2);}
</script>
</body>
</html>
"""


LEGACY_UI_HTML = LOCAL_UI_HTML
STATIC_ROOT = Path(__file__).with_name("static")
LOCAL_UI_HTML = (STATIC_ROOT / "practice.html").read_text(encoding="utf-8")


class BatchSealLocalHandler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(10)

    def log_message(self, format, *args):
        return

    def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
        raw = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _trusted_host(self) -> bool:
        return self.headers.get_all("Host") == [f"127.0.0.1:{self.server.server_address[1]}"]

    def _read_json(self) -> Dict[str, Any]:
        if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length", [])) != 1:
            raise ValueError("INVALID_REQUEST_LENGTH")
        length = int(self.headers["Content-Length"])
        if not 0 < length <= 16 * 1024 * 1024:
            raise ValueError("INVALID_REQUEST_LENGTH")
        body = self.rfile.read(length)
        if len(body) != length:
            raise ValueError("INCOMPLETE_REQUEST")
        req = json.loads(body.decode("utf-8"))
        if not isinstance(req, dict):
            raise ValueError("JSON_OBJECT_REQUIRED")
        return req

    def do_GET(self) -> None:
        if not self._trusted_host():
            self._send_json(403, {"error": "UNTRUSTED_HOST"})
            return
        if self.path in ("/", "/index.html", "/legacy"):
            raw = (LEGACY_UI_HTML if self.path == "/legacy" else LOCAL_UI_HTML).replace("__BATCHSEAL_SESSION_TOKEN__", self.server.session_token).encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(raw)
        elif self.path in ("/static/practice.js", "/static/practice.css"):
            raw = (STATIC_ROOT / self.path.rsplit("/", 1)[1]).read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/javascript" if self.path.endswith(".js") else "text/css")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(raw)
        elif self.path == "/api/health":
            self._send_json(200, {"status": "OK", "mode": "LOCAL_ONLY_ZERO_EGRESS"})
        else:
            self._send_json(404, {"error": "NOT_FOUND"})

    def _workspace_path(self, value: str) -> Path:
        root = self.server.workspace
        supplied = Path(value)
        candidate = supplied if supplied.is_absolute() else root / supplied
        resolved = candidate.resolve()
        if not resolved.is_relative_to(root):
            raise ValueError("PATH_OUTSIDE_WORKSPACE")
        if resolved.is_relative_to(root / "practice") or resolved.is_relative_to(root / "licensing"):
            raise ValueError("USE_CLIENT_BOUND_PRACTICE_API")
        # Reject all existing symlink components, even links within the workspace.
        anchor = next((parent for parent in (candidate, *candidate.parents) if parent.resolve() == root), None)
        if anchor is None:
            raise ValueError("PATH_OUTSIDE_WORKSPACE")
        relative = candidate.relative_to(anchor)
        current = root
        for part in relative.parts:
            if part == "..":
                raise ValueError("PARENT_PATH_REJECTED")
            current = current / part
            if current.is_symlink():
                raise ValueError("SYMLINK_PATH_REJECTED")
        return resolved

    def do_POST(self) -> None:
        expected_origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        origins = self.headers.get_all("Origin", [])
        if not self._trusted_host() or (origins and origins != [expected_origin]):
            self._send_json(403, {"error": "UNTRUSTED_ORIGIN_OR_HOST"})
            return
        tokens = self.headers.get_all("X-BatchSeal-Token", [])
        if len(tokens) != 1 or not secrets.compare_digest(tokens[0].encode("utf-8"), self.server.session_token.encode("ascii")):
            self._send_json(403, {"error": "INVALID_SESSION_TOKEN"})
            return
        if self.headers.get_content_type() != "application/json":
            self._send_json(415, {"error": "JSON_REQUIRED"})
            return
        try:
            req = self._read_json()
            entitlement = None
            if self.server.licensed and self.path != "/api/license":
                from batchseal.licensing.offline import license_status
                entitlement = license_status(self.server.workspace / "licensing", self.server.vendor_pubkey)
                if self.path in {"/api/init-keys", "/api/seed", "/api/propose", "/api/approve"} and "desktop" not in entitlement["features"]:
                    raise ValueError("SIGNED_PRO_ENTITLEMENT_REQUIRED")
            if self.path == "/api/practice":
                from batchseal.desktop.practice import PracticeService
                if entitlement is not None:
                    # Safety operations and access to existing evidence remain available after expiry.
                    if req.get("action") in {"create", "restore", "propose", "approve"} and "clients" not in entitlement["features"]:
                        raise ValueError("SIGNED_PRACTICE_ENTITLEMENT_REQUIRED")
                result = PracticeService(self.server.workspace / "practice", self.server.session_token, allow_signed_evidence=entitlement is None or "signed_evidence" in entitlement["features"]).handle(req)
                self._send_json(200, result)
            elif self.path == "/api/license":
                from batchseal.licensing.offline import LicenseStore, license_status
                root = self.server.workspace / "licensing"
                result = (LicenseStore(root, self.server.vendor_pubkey).activate(req["license"])
                          if req.get("action") == "activate" else license_status(root, self.server.vendor_pubkey))
                self._send_json(200, result)
            elif self.path == "/api/inspect":
                raw = base64.b64decode(req["file_b64"], validate=True)
                rail = req.get("rail") or auto_detect_rail(raw)
                mod_table = load_valacdos_table(self._workspace_path(req["valacdos"])) if req.get("valacdos") else None
                parsed = PARSERS[rail](raw, uk_modulus_table=mod_table)
                self._send_json(200, {
                    "rail": parsed.rail, "file_sha256": parsed.file_sha256,
                    "entry_count": len(parsed.entries), "structural_errors": parsed.structural_errors,
                    "rail_warnings": parsed.rail_warnings,
                    "entries_preview": [
                        {"index": e.entry_index, "payee_id": e.payee_id, "payee_name": e.payee_name,
                         "account_masked": mask_account(e.account_id), "amount_minor": e.amount_minor, "currency": e.currency}
                        for e in parsed.entries[:25]
                    ],
                })
            elif self.path == "/api/init-keys":
                out_dir = self._workspace_path(req["out_dir"])
                out_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
                if any((out_dir / name).exists() or (out_dir / name).is_symlink() for name in ("maker.key.json", "approver.key.json", "admin_recovery.key.json", "payees.lock.json")):
                    raise ValueError("VAULT_ALREADY_EXISTS")
                m_priv, m_pub = generate_keypair()
                a_priv, a_pub = generate_keypair()
                r_priv, r_pub = generate_keypair()
                org_hmac = os.urandom(32)
                save_encrypted_key(out_dir / "maker.key.json", "MAKER", m_priv, req["maker_passphrase"], org_hmac_key=org_hmac)
                save_encrypted_key(out_dir / "approver.key.json", "APPROVER", a_priv, req["approver_passphrase"])
                save_encrypted_key(out_dir / "admin_recovery.key.json", "ADMIN_RECOVERY", r_priv, req["admin_passphrase"], org_hmac_key=org_hmac)
                lf = PayeeLockfile(req["org_name"], org_hmac, m_pub, a_pub, admin_recovery_pub=r_pub)
                lf.save(out_dir / "payees.lock.json")
                self._send_json(200, {"status": "INITIALIZED", "lockfile": str(out_dir / "payees.lock.json")})
            elif self.path == "/api/seed":
                m_priv, _, org_hmac = load_encrypted_key(self._workspace_path(req["maker_key"]), req["maker_passphrase"])
                a_priv, _, _ = load_encrypted_key(self._workspace_path(req["approver_key"]), req["approver_passphrase"])
                lf = PayeeLockfile.load(self._workspace_path(req["lockfile"]), org_hmac)
                raw = base64.b64decode(req["file_b64"], validate=True)
                rail = req.get("rail") or auto_detect_rail(raw)
                parsed = PARSERS[rail](raw, uk_modulus_table=None)
                if parsed.structural_errors or parsed.rail_warnings or not parsed.entries or len(parsed.entries) > 200 or lf.data["events"]:
                    raise ValueError("SEED_REQUIRES_EMPTY_REGISTRY_AND_CLEAN_NONEMPTY_BATCH")
                ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                today = datetime.date.today().isoformat()
                for e in parsed.entries:
                    lf.enroll_or_update_payee(
                        maker_priv=m_priv, approver_priv=a_priv,
                        payee_id=e.payee_id or e.payee_name, payee_name=e.payee_name, rail=e.rail,
                        bank_id=e.bank_id, account_id=e.account_id, historical_amounts_cents=[e.amount_minor],
                        last_paid_date=today, oob_method="SEEDED_VERIFIED_BATCH", oob_verifier="Controller",
                        oob_note=f"Seeded sha256={parsed.file_sha256[:12]}", timestamp=ts,
                    )
                lf.save(self._workspace_path(req["lockfile"]))
                self._send_json(200, {"status": "SEEDED", "enrolled_count": len(parsed.entries), "head_hash": lf.head_hash()})
            elif self.path == "/api/preflight":
                _, maker_pub, org_hmac = load_encrypted_key(self._workspace_path(req["maker_key"]), req["maker_passphrase"])
                lf = PayeeLockfile.load(self._workspace_path(req["lockfile"]), org_hmac)
                raw = base64.b64decode(req["file_b64"], validate=True)
                rail = req.get("rail") or auto_detect_rail(raw)
                rep = run_batchseal_preflight(raw, rail, lf, org_hmac, eval_date=req.get("eval_date") or datetime.date.today().isoformat(), uk_modulus_table=None, synthetic_demo=req.get("synthetic_demo") is True, trusted_checkpoint=req.get("trust_checkpoint"), trusted_maker_pubkey=maker_pub)
                res: Dict[str, Any] = {
                    "trust_mode": rep.trust_mode,
                    "decision": rep.decision, "rail": rep.rail, "file_sha256": rep.file_sha256,
                    "lockfile_head_hash": rep.lockfile_head_hash, "entry_count": rep.entry_count,
                    "total_credit_minor": rep.total_credit_minor, "total_debit_minor": rep.total_debit_minor,
                    "elapsed_ms": round(rep.elapsed_ms, 2), "findings": [f.__dict__ for f in rep.findings],
                }
                if req.get("cert_out") and req.get("approver_key") and req.get("approver_passphrase") and (entitlement is None or "signed_evidence" in entitlement["features"]):
                    a_priv, a_pub, _ = load_encrypted_key(self._workspace_path(req["approver_key"]), req["approver_passphrase"])
                    if a_pub != lf.current_keys()[1]:
                        raise PermissionError("CERTIFICATE_SIGNER_NOT_ACTIVE_APPROVER")
                    cert = issue_audit_certificate(rep, a_priv, a_pub, req.get("approver_name", "Controller"))
                    self._workspace_path(req["cert_out"]).parent.mkdir(parents=True, exist_ok=True)
                    atomic_json(self._workspace_path(req["cert_out"]), cert)
                    if req.get("html_out"):
                        atomic_bytes(self._workspace_path(req["html_out"]), render_certificate_html(cert).encode())
                    res["certificate_path"] = req["cert_out"]
                self._send_json(200, res)
            elif self.path == "/api/propose":
                m_priv, _, org_hmac = load_encrypted_key(self._workspace_path(req["maker_key"]), req["maker_passphrase"])
                lf = PayeeLockfile.load(self._workspace_path(req["lockfile"]), org_hmac)
                ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                prop = lf.propose_payee_update(
                    maker_priv=m_priv, payee_id=req["payee_id"], payee_name=req["payee_name"], rail=req["rail"],
                    bank_id=req["bank_id"], account_id=req["account_id"], historical_amounts_minor=req.get("history", []),
                    last_paid_date=req.get("last_paid_date") or datetime.date.today().isoformat(),
                    oob_method=req.get("oob_method", "CALLBACK_ON_FILE_NUMBER"), oob_verifier=req["oob_verifier"],
                    oob_note=req.get("oob_note", ""), timestamp=ts,
                )
                atomic_json(self._workspace_path(req["out"]), prop)
                self._send_json(200, {"status": "PROPOSAL_CREATED", "proposal_path": req["out"], "event_hash": prop["event_hash"]})
            elif self.path == "/api/approve":
                a_priv, _, _ = load_encrypted_key(self._workspace_path(req["approver_key"]), req["approver_passphrase"])
                lf = PayeeLockfile.load(self._workspace_path(req["lockfile"]), b"")
                prop = json.loads(self._workspace_path(req["proposal"]).read_text(encoding="utf-8"))
                ev_hash = lf.approve_proposal(prop, a_priv)
                lf.save(self._workspace_path(req["lockfile"]))
                self._send_json(200, {"status": "APPROVED_AND_APPENDED", "event_hash": ev_hash, "head_hash": lf.head_hash()})
            elif self.path == "/api/verify-cert":
                cert_doc = json.loads(self._workspace_path(req["cert"]).read_text(encoding="utf-8"))
                raw = base64.b64decode(req["file_b64"], validate=True) if req.get("file_b64") else None
                ok, msg = verify_audit_certificate(cert_doc, payment_file_bytes=raw, trusted_approver_pubkey=req.get("trusted_approver"), trusted_head_hash=req.get("trusted_head"))
                self._send_json(200, {"valid": ok, "message": msg, "verification_scope": "PINNED_SIGNATURE" if req.get("trusted_approver") and req.get("trusted_head") else "SIGNATURE_INTEGRITY_ONLY"})
            elif self.path == "/api/export-pack":
                a_priv, _, _ = load_encrypted_key(self._workspace_path(req["approver_key"]), req["approver_passphrase"])
                doc = export_annual_compliance_pack(
                    lockfile_path=self._workspace_path(req["lockfile"]),
                    certs_dir=self._workspace_path(req["certs_dir"]) if req.get("certs_dir") else None,
                    out_zip_path=self._workspace_path(req["out_zip"]), approver_priv=a_priv,
                    approver_name=req.get("approver_name", "Controller"),
                    audit_period=req.get("audit_period", "FY2026"),
                )
                self._send_json(200, {"status": "EXPORTED", "out_zip": req["out_zip"], "summary": doc["manifest"]["summary"]})
            else:
                self._send_json(404, {"error": "NOT_FOUND"})
        except Exception as exc:
            code = str(exc) if isinstance(exc, ValueError) and re.fullmatch(r"[A-Z0-9_]{1,100}", str(exc)) else "OPERATION_REJECTED"
            self._send_json(400, {"error": code, "action": "Check inputs, passphrases, trust checkpoint and workspace permissions."})


class BoundedLocalServer(ThreadingHTTPServer):
    daemon_threads = True
    def __init__(self, *args, **kwargs):
        self._slots = threading.BoundedSemaphore(4)
        super().__init__(*args, **kwargs)

    def process_request(self, request, address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self._slots.release()


def create_local_server(port: int = 8765, workspace: Path = Path("."), vendor_pubkey=None, licensed=False) -> Tuple[ThreadingHTTPServer, int]:
    root = workspace.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("WORKSPACE_MUST_BE_DIRECTORY")
    srv = BoundedLocalServer(("127.0.0.1", port), BatchSealLocalHandler)
    srv.licensed = licensed
    srv.vendor_pubkey = vendor_pubkey
    srv.workspace = root
    srv.session_token = secrets.token_urlsafe(32)
    return srv, srv.server_address[1]
