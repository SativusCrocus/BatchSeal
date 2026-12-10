# Project state — 2026-12-10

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

## Current release verification
Remote CI at e63c8fd passed Chromium E2E, security scans, wheel install, Linux native build,
Windows native build/tests and Linux Python 3.11/3.12/3.14. Python 3.10 failed because the
lock selected pycparser 3.12 (requires Python 3.11); pin corrected to compatible 3.11 and the Python 3.10-only typing-extensions dependency explicitly locked.
macOS jobs used retired macos-14 runners; moved to supported macos-15, with Intel native build added. Duplicate branch push/PR
runs removed. Local expanded suite is now 32 passing tests, including interrupted rotation repair and duplicate-active-recovery prevention.

Pending continuation edits add Pro certificate/desktop gates without suppressing findings,
readable proposal review, licence status, client-switch draft clearing and modern package metadata.

## Outstanding engineering
Verify the corrected dependency lock on Python 3.10 and macOS CI. Expand browser coverage for
client switching and backup/restore. Rebuild final artifacts, verify source/artifact checksums,
update PR #1 description and record final CI. Manual signing/notarisation workflow and dry-run script are prepared, unconfigured and not executed. Frozen UI smoke now verifies actual packaged routes.
No new application architecture or reimplementation is needed.

## External production blockers
Independent cryptographic/security review; authoritative bank layout and complete UK modulus
exception validation; physical Windows 11/macOS Intel/target OS acceptance; Developer ID,
notarisation and Authenticode credentials; merchant configuration and genuine sandbox purchase,
refund/renewal tests; commercial terms and private support ownership. Legacy Recovery keystores
lack HMAC material and need a separately secured Maker-key backup. Same-OS-user compromise and
filesystem races remain explicitly outside the enforced boundary, requiring independent review.

## Exact next actions
Commit the compatible lock and runner fixes with the verified pending entitlement/UI changes.
Inspect new CI, repair any failures, complete browser journeys and final release artifact checks.
Keep PR #1 draft; do not merge, enable checkout or publish a production release.

Recovery now requires archiving an active original before restoring the same identities into another vault. Client-switch drafts reset. Expanded Chromium journeys passed on the earlier corrected commit; the final added recovery rule awaits CI.
