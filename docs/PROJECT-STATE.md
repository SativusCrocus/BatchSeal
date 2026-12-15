# Project state — 2026-12-10

## Current milestone
The synthetic Practice release candidate and deployment preparation were merged through
PR #1 into main with explicit user approval. Merge commit:
`757e34eda29388e2c9110804b98c9a6fd40a4c1a`. Continue from current main.
Original recovery base: `5b68e8a40f0242a14ea028e44f2dee30c18feced`.
All 11 CI jobs passed on final code candidate
`7a50460107514a556b615be0406ac32c1e39d6d4`:
https://github.com/SativusCrocus/BatchSeal/actions/runs/48592390295
Implementation, automated validation and candidate packaging are complete within the
available environment. Subsequent documentation-only commits record these results; use
PR #1 for current-head CI status. Artifacts identify the tested code commit in build metadata.
The user subsequently authorised committing/pushing all updates, merging PR #1 and deploying
the public inspector to the existing Vercel project. Live billing and real payment processing
remain disabled. Deployment covers only `web_inspector/`; client vaults and the local engine
must never be uploaded. The earlier documentation-head ARM allocation failures were superseded: all 11 PR checks
passed on `c6e5ece83a3d64fb26273fbc2e67114bf6587fe8` before the approved merge.

## Completed implementation
- Fail-closed unpinned trust; explicit signed synthetic labels; validated registry events,
  current/historical signer binding, checkpoints, rotation and stale-writer protections.
- Bounded parser inputs, exact ISO pennies/currency checks, fixed-format trailer ordering,
  malformed registry rejection, stale name-alias removal and bounded lookalike processing.
- Bounded regular-file reads, private atomic writes, complete evidence membership and
  rendered-summary verification, hidden CLI passphrases and loopback request boundaries.
- Client-bound Practice dashboard: create/select, enrolment proposal/countersignature,
  checkpoint management, verification/history, incident review and signed evidence export.
- Encrypted backup/restore, archive/unarchive, Recovery plus surviving-role rotation and
  interrupted committed-rotation repair. Archive the original before restoring its identity
  into another vault; duplicate active identities cannot be unarchived.
- Responsive UI, clear decisions, readable proposals, first-run/empty states, sample files,
  client-switch draft/secret clearing, stale-response handling and inactivity secret clearing.
- Device-bound vendor-signed v2 entitlements: serial replay checks, renewal, expiry/grace,
  bounded offline refresh, signed revocations and local clock-rollback detection. Pro and
  Practice gates preserve every finding and existing evidence. Unavailable commercial state
  grants only Core safety checks without resetting licence history.
- Freemius documented request boundary and synthetic fixtures. No live transport, merchant
  fulfilment or checkout is enabled; provider responses cannot grant unsigned entitlements.
- Versioned wheel/sdist, hashed portable runtime lock, native Linux/Windows/macOS ARM/Intel
  CI bundles, frozen UI smoke, licence notices, SBOM, artifact checksums and fresh-install checks.
- Manual reviewed signing-candidate workflow and macOS signing/notarisation script prepared;
  dry run only. No signing runner, credentials, notarised package or published release exists.
- Onboarding, threat model, retention/deletion, incident response, backup/recovery, disclosure,
  support, distribution and independent pilot/security-review guides.

## Validation
- Local macOS ARM64 / Python 3.14: 34 tests passed, preserving original assertions. This
  includes 1,000 deterministic malformed-parser samples and actual licensed HTTP verification
  with corrupt commercial state, nested JSON and extreme timestamp handling. Bandit: zero findings; tracked-file credential scan passed.
- Final complete remote matrix: Ubuntu Python 3.10/3.11/3.12/3.14, Windows Python 3.12,
  macOS ARM Python 3.12, Intel Mac tests, four native builds and packaged loopback UI smoke.
- Chromium CI end-to-end: client setup, enrolment, reviewed pin, PASS/account-swap BLOCK,
  incident review, signed pack verification, encrypted backup/restore, archive/unarchive,
  client-switch clearing, responsive layout and no external payment-workflow requests.
- Runtime pip-audit: no known vulnerabilities. Gitleaks historical scan: no detected leaks.
  These automated checks are not an independent audit or guarantee of absence.
- Local wheel/sdist/native builds and fresh wheel/sdist installs succeeded. Repeated final
  wheels and the Linux CI wheel were byte-identical: SHA-256
  `8c57525250834b7c3a292c635d1f0c9f9c8ff24598fb9d96207d03c03a423eed`.
  Source and artifact manifests verified. Four native bundles, portable packages and runtime
  SBOM downloaded from the final successful CI; native metadata identifies the code commit.
  Signing dry-run inspected 52 Mach-O files without signing or notarising anything.
- Local standalone Chromium is sandbox-blocked; real browser automation ran successfully
  in CI. In-app browser separately confirmed client creation/proposal/countersignature.

## Architecture decisions and known limitations
Preserve Python, the existing ten parser profiles, CLI, static inspector and loopback UI.
Two direct runtime dependencies; no Electron, telemetry, cloud payment processing or AI APIs.
This is a single local OS operator workspace, not secure multi-user tenancy. A workspace
checkpoint cache is not an independent trust anchor; the operator must separately protect
and authenticate current trust. Same-OS-user compromise, filesystem substitution races,
root compromise and malicious browser extensions remain outside the enforced boundary.
Locks fail closed and require investigation after a crash. Legacy Recovery keys lack the
organisation HMAC material and require a separately secured Maker-key backup.
Build-tool transitives are not fully hash-locked; native binaries are not claimed reproducible
across hosts. No confirmed critical defect found in this continuation remains unaddressed;
that statement is limited to this review and does not establish production security.

## External production blockers
1. Independent cryptographic/security review and browser/API penetration testing, including
   OS/filesystem races, key custody, recovery and independently protected trust lifecycle.
2. Authoritative bank layouts and complete UK modulus exception validation. All current
   adapter fixtures are synthetic, not bank certification.
3. Physical Windows 11, target macOS/M4/Intel and Linux acceptance; cross-machine recovery.
4. Legitimate Developer ID/notarisation and Authenticode credentials, controlled signing
   runners, required environment reviewers and separate release approval.
5. Merchant product and vendor-key custody configuration; genuine sandbox purchase, renewal,
   refund/revocation/device-replacement tests and fulfilment. Live checkout stays disabled.
6. Commercial/privacy/retention review, named private support and incident ownership.

## Exact next actions
The user has approved merging PR #1 and deploying the static inspector. Verify the exact
merge commit, deploy only `web_inspector/` to the existing Vercel project, then check HTTPS
responses, CSP hashes, local-only sample processing and disabled checkout. Preserve the 0.5.0rc1 artifact
checksums and build provenance before the 14-day CI artifact retention expires.

Before any production rollout, the owner must arrange independent security/bank validation,
physical OS and cross-machine recovery acceptance, legitimate signing infrastructure, merchant
sandbox/fulfilment verification, commercial/privacy review and private support ownership.
Record the evidence in the pilot checklist. Fix findings on this branch with regression tests.
Do not merge, publish, enable billing or use real payment data without explicit approval.
Do not repeat completed Practice/security implementation merely because a new session starts.

## README and architecture continuation
The README now documents the implemented 0.5.0rc1 workflows, installation, CI and limitations.
Original code-generated SVG/GIF architecture assets trace a synthetic account swap through
client binding, independent trust, parsing/fingerprinting, rules, BLOCK and optional evidence.
The public architecture page includes a still-image control and reduced-motion fallback.
Pillow is optional documentation tooling only; application dependencies are unchanged.

Vercel deployment is authorised but not yet completed: the saved CLI token was invalid.
A standard Vercel device sign-in was opened; authentication is the remaining external step.
Do not claim the new website is deployed until the CLI confirms and HTTPS/browser checks pass.

## Local frontend review — 2026-12-14
Public inspector and Practice presentation updated against 90d2118. Practice uses a
collapsible mobile menu with heading focus after navigation. The public illustration
shows a synthetic desktop decision. Browser checks remain structural only. No release,
deployment, payment logic or entitlement change is included.

## Distribution review, 15 December 2026
Two educational routes open synthetic browser examples for a short Bacs record and a payroll descriptor warning. Descriptor messages ask for purpose review. The inspector CSP hash follows the script change. Desktop decisions, billing and signed evidence remain unchanged. No release included.
