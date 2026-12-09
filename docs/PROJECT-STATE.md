# Project state — 2026-12-09

## Current milestone
Security and Practice milestones implemented; release validation and documentation in progress.
Base: recovery branch `fix/production-hardening-20261209`, commit `5b68e8a`.

## Implemented in this continuation
Default unpinned decisions block; explicit synthetic mode is carried in signed evidence.
ISO 20022 exact pennies and supported currency exponent checks; bounded parser entry points.
Reject records after fixed-format control trailers, malformed registry bodies/public keys,
and stale beneficiary name aliases. Bounded regular-file reads, atomic evidence writes,
complete evidence archive membership and rendered-summary verification. Hidden CLI prompts.
Mac workspace alias fix. Recovery keys in new vaults now also encrypt the organisation HMAC key.

## Validation
Baseline on macOS ARM64 / Python 3.14: 13 tests, 12 passed, one pre-existing workspace
alias failure. Expanded suite: 29 passing tests on macOS ARM64 / Python 3.14. Runtime dependency audit: no known vulnerabilities. Bandit: no findings. Gitleaks historical scan: no leaks. In-app browser confirmed client creation, blinded proposal and countersignature. Standalone Chromium launch is blocked by the local macOS sandbox; CI E2E is pending. Wheel, sdist and macOS ARM64 native bundle built; frozen --version smoke passed.

## Architecture decisions
Keep two runtime dependencies and browser-on-loopback architecture. No Electron or hosted
payment processing. Independent checkpoints are operator-reviewed trust inputs, not proof
of bank-authorised payees. No claims of same-OS-user adversary resistance. Local file locks
fail closed; stale locks require investigation, never automatic deletion.

## Practice and licensing implementation
Client-bound local dashboard, explicit checkpoint import, verification/history/incidents, signed evidence export, encrypted backup/restore, archive/unarchive and Recovery plus surviving-role rotation are implemented. Device-bound signed v2 offline entitlements implement serial replay checks, expiry, grace, bounded refresh, renewal and signed revocation import. Licensed mode gates client provisioning/enrolment while preserving safety operations. Default pilot remains explicitly synthetic.

## Outstanding
Finish client dashboard, isolated history/evidence/backup/recovery flows and E2E tests.
Finish signed entitlement activation/renewal/revocation boundary with synthetic fixtures.
Build packages, cross-platform CI, security scans, checksums, operational documentation.
Push logical commits to PR #1, inspect CI. No production release or merge.

## External blockers
Independent cryptographic/security review; authoritative bank layout and modulus exception
validation; Windows/macOS Intel/Linux execution through CI; signing certificates and Apple
notarisation credentials; merchant configuration and genuine sandbox purchase/refund tests;
commercial terms and support ownership. Existing legacy Recovery keystores lack HMAC recovery
material and require a separately secured Maker-key backup for disaster recovery.

## Exact next actions
Run full tests; complete Practice API/UI and exercise two synthetic clients end to end.
Then implement entitlement lifecycle and locked distribution workflows; update this record.
