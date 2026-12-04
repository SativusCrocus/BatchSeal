# BatchSeal — 90-Second BEC Interception Demo Script

**Goal:** Show a municipal treasurer, controller, or CAS partner in 90 seconds why syntax validators and bank portals miss a normal-dollar $15,000 BEC account swap, and how BatchSeal halts it locally in <1 second with zero cloud upload.

## Prep (Run Once Before Recording)
```bash
python3 scripts/generate_demo_fixtures.py --out-dir ./demo_run
```

## Shot-by-Shot Script

- **0:00–0:15 (The Hook):** Open `demo_bec_swap_15k.ach` in a text editor or the free browser inspector (`web_inspector/index.html`). Point out: *"This is a 100% valid 94-character NACHA file for ACME Paving LLC—exact control totals, valid ABA Mod-10 routing checksum, normal $15,000 invoice. Every syntax validator and $25,000 threshold rule lets it straight through to the bank."*
- **0:15–0:35 (Run BatchSeal Pre-Flight):** Run `batchseal preflight demo_run/demo_bec_swap_15k.ach` (or drop it into the `127.0.0.1` Local Pro UI). Immediately show the red `BLOCK_FAIL_CLOSED` banner: `R01_ACCOUNT_CHANGED — Bank account CHANGED vs signed lockfile (locked=******9941, batch=******7776)`.
- **0:35–0:55 (Zero Plaintext Proof):** Open `payees.lock.json` on screen and search for `8840129941` — **0 matches**. Show the keyed `HMAC-SHA256` fingerprint and the two distinct Ed25519 signatures (`maker_sig` + `approver_sig`).
- **0:55–1:15 (Clean Run & Signed Audit Certificate):** Run `batchseal preflight demo_run/demo_clean_payroll.ach` → green `PASS` in `< 1 ms`, generating `2026-12-04.cert.json` and printable `2026-12-04.cert.html`.
- **1:15–1:30 (Offline Auditor Verification & CTA):** Run `batchseal verify-cert` offline to confirm `VALID_CERTIFICATE` bound to the exact file SHA-256. Close: *"100% offline, Apache-2.0 core, 15-minute setup from last month's batch. Reserve a Founding Pro license at $199/yr with a 30-day refund."*
