<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/cover-dark.svg">
  <img src="./assets/cover-light.svg" alt="BatchSeal — Verify before money moves. Local payment integrity, signed payee history and verifiable evidence." width="100%">
</picture>

<div align="center">

**Local verification of payment batches against approved, signed payee history.**

[Quick start](#quick-start) · [Animated architecture](#how-the-architecture-works) · [Practice](#practice-workflows) · [Security](#security-boundary) · [Documentation](#documentation)

`0.5.0rc1` · `Python 3.10+` · [Apache-2.0](./LICENSE) · **Synthetic evaluation candidate**

[![Verification and builds](https://github.com/SativusCrocus/BatchSeal/actions/workflows/ci.yml/badge.svg)](https://github.com/SativusCrocus/BatchSeal/actions/workflows/ci.yml)

</div>

A structurally valid payment file can still contain a substituted account. BatchSeal checks the exact file against a cryptographically signed beneficiary registry and an independently protected trust checkpoint. It returns findings and a deterministic decision before the operator releases the file through their existing banking workflow.

**No bank credentials. No custody of funds. No remote payment-file upload.** The Python engine, client vaults and signing keys stay on the operator's machine. The public browser inspector is a separate, stateless tool.

> [!IMPORTANT]
> Evaluate with synthetic files only. BatchSeal is not independently audited, bank-certified or payment authorisation. Native candidate bundles are unsigned. Live checkout remains disabled. See the [release blockers](./docs/PROJECT-STATE.md#external-production-blockers).

## What is implemented

| Area | Available in 0.5.0rc1 |
| :--- | :--- |
| **Local verification** | Ten parser profiles; keyed account fingerprints; ten deterministic rules; fail-closed registry and checkpoint verification. |
| **Practice dashboard** | Client creation and switching, separate keys, payee proposals and countersignatures, reviewed checkpoints, verification history and incident notes. |
| **Evidence and recovery** | Optional signed certificates and evidence packs, encrypted backup/restore, archiving, role rotation and interrupted-rotation repair. |
| **Offline entitlements** | Vendor-signed, device-bound Pro/Practice licences, renewal, expiry/grace, bounded offline refresh, revocation import and serial replay checks. |
| **Distribution** | Wheel and source packages; native CI builds for macOS ARM64/Intel, Windows x64 and Linux x64; runtime lock, SBOM and checksums. |

The [Practice walkthrough](./docs/practice-onboarding.md) covers the working UI. The [project state](./docs/PROJECT-STATE.md) records the tested commits, implementation decisions and remaining external gates.

## How the architecture works

The animation traces a **synthetic account substitution**. Moving markers represent local data flow, not network requests or bank transfers.

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="./web_inspector/assets/architecture.svg">
  <img src="./web_inspector/assets/architecture.gif" alt="Animated BatchSeal architecture: choose a client; authenticate the dual-signed registry against an independent checkpoint; parse and fingerprint payment accounts; run ten rules; block an account substitution; optionally sign evidence. The public inspector and commercial entitlements are separate boundaries." width="100%">
</picture>

[Static diagram / reduced-motion view](./web_inspector/assets/architecture.svg) · [Animation file](./web_inspector/assets/architecture.gif) · [Architecture walkthrough](./docs/architecture.md)

1. **Bind the client.** The local dashboard supplies a session/client context and expected registry head. Each client has separate signing identities and an organisation HMAC key.
2. **Authenticate trust.** Verify the registry's signed history, active identities and current head against an independently reviewed checkpoint. Missing, stale or inconsistent trust blocks verification by default.
3. **Parse and fingerprint.** Parse bounded payment bytes using the selected rail profile. Derive HMAC-SHA256 account fingerprints and retain the original file's SHA-256.
4. **Evaluate rules.** Check account substitution, new payees, shared destinations, lookalikes, amount outliers, split payments, duplicates, dormancy, structural issues and registry integrity.
5. **Return a decision.** Preserve all findings. The operator must enforce the result and ensure the exact reviewed bytes reach the existing release process.
6. **Record evidence.** Where available, an Approver-signed certificate binds the file hash, registry head, decision and trust mode. Evidence packs can be verified independently with trusted identities/checkpoints.

| Decision | Meaning |
| :--- | :--- |
| `PASS` | No findings from the configured checks against the supplied trusted state. This does not authorise a bank transfer. |
| `HOLD_FOR_APPROVAL` | One or more findings need review, with no critical finding. |
| `BLOCK_FAIL_CLOSED` | A critical finding or unverifiable input/trust state prevents a passing result. |

The diagram does not imply two independent human operators: Maker and Approver are distinct cryptographic identities. [Threat model and limitations →](./docs/security-model.md)

## Quick start

Use a trusted Python installation. On Apple Silicon, use native ARM64 Python; Python 3.12+ is a convenient installation choice.

```sh
git clone https://github.com/SativusCrocus/BatchSeal.git
cd BatchSeal
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements/runtime.lock
.venv/bin/python -m pip install --no-deps .
mkdir -m 700 synthetic-workspace
.venv/bin/batchseal ui --workspace "$PWD/synthetic-workspace"
```

Open **http://127.0.0.1:8765**. If that port is in use, add `--port 8766`. The default UI is explicitly a synthetic evaluation workspace. Stop it with Ctrl+C.

Generate synthetic files and try stateless inspection:

```sh
.venv/bin/python scripts/generate_demo_fixtures.py --out-dir demo_run
.venv/bin/batchseal inspect demo_run/demo_clean_vendor.ach
```

For Windows, native bundles, wheel installation, upgrade/removal and signing limitations, follow the [distribution guide](./docs/distribution.md). Obtain candidate packages from the **Artifacts** section of a successful [CI run](https://github.com/SativusCrocus/BatchSeal/actions/workflows/ci.yml). Verify the manifest and the reviewed source commit; checksums alone do not authenticate a publisher.

## Practice workflows

- Create a client with distinct Maker, Approver and Recovery identities.
- Propose a beneficiary change, review it and countersign with the Approver identity.
- Independently review and import the current registry checkpoint. The application does not silently trust a supplied registry.
- Verify a synthetic batch, review findings and retain client-specific history and incident notes.
- Export signed evidence when available; take encrypted backups and test restoration with a separately protected checkpoint.
- Archive clients or recover a signing role using Recovery plus the surviving role. Archive an original before restoring its identities into another active vault.

Client switching clears drafts, selected files and secrets. The server validates client context, key binding and expected heads. This remains **one local OS operator workspace**, not secure multi-user tenancy. Raw payment files are not persisted in Practice history.

## Product surfaces and licensing

| Surface | Role | Entry point |
| :--- | :--- | :--- |
| **Core CLI** | Free local inspection, registry workflows and verification | [CLI guide](./docs/usage.md) |
| **Practice dashboard** | Client-bound local approvals, verification, history and recovery | `batchseal ui` |
| **Legacy single-vault UI** | Existing local setup, enrolment and preflight workflows | `/legacy` on the local server |
| **Public inspector** | Selected syntax/checksum checks entirely in the visitor's browser; no trusted registry | [Live inspector](https://batchseal-inspector.vercel.app/) |

Core provides inspection and verification. Pro adds supported desktop convenience and new signed evidence; Practice adds multi-client provisioning and enrolment. Support is not claimed to be staffed until an owner is established. Licensed mode uses `--licensed --vendor-key /trusted/vendor-public.txt`; the vendor key must be distributed independently.

**Licence failures never change a payment decision or suppress critical findings.** Expired, revoked, malformed or unavailable commercial state retains Core safety checks and access to existing evidence. Offline revocation takes effect on signed import or expiry of the offline validity window. The Freemius boundary is prepared, but merchant fulfilment and live checkout are not enabled. [Licensing details](./docs/licensing.md) · [Checkout boundary](./docs/hosted-checkout.md)

## Payment formats

| Core formats | UK bank CSV profiles |
| :--- | :--- |
| NACHA ACH — US | NatWest Bankline |
| Bacs Standard 18 — UK | Barclays.Net |
| ISO 20022 pain.001 — UK/EU | Lloyds |
| Direct Entry ABA — Australia | HSBCnet |
| CPA-005 EFT — Canada | Santander |

Select the precise profile with `--rail`. These adapters use synthetic fixtures; they are **not bank-certified**. Authoritative layouts and complete UK modulus exception handling remain production gates. The public inspector supports a smaller set of selected checks than the Python core. [Parser and protocol details](./docs/protocol.md)

## Validation and builds

```sh
.venv/bin/python -m unittest discover -s tests -v
shasum -a 256 -c SHA256SUMS.txt
```

The 34-test suite covers multi-rail scenarios, trust replacement/rollback, malformed inputs, key rotation/recovery, client isolation, localhost request boundaries, evidence authenticity and entitlement failure handling. It includes 1,000 deterministic malformed-parser samples. Chromium CI exercises complete Practice journeys, recovery, client switching and responsive layouts.

CI tests Linux on Python 3.10/3.11/3.12/3.14, Windows and macOS ARM on Python 3.12, plus Intel Mac source/install tests. Four native builds exercise their frozen executable and bundled UI. Packaging checks install the wheel and source archive in a fresh environment. Bandit, dependency auditing, credential-pattern scanning, a runtime CycloneDX SBOM and artifact checksums run in CI. A separate historical Gitleaks scan was completed during hardening.

The final code candidate passed all 11 jobs; consult [current CI](https://github.com/SativusCrocus/BatchSeal/actions/workflows/ci.yml) for subsequent commits. Repeated wheel builds matched across the local Mac and Linux CI. Native binaries are not claimed reproducible across hosts, and build-tool transitive dependencies are not fully hash-locked.

To regenerate the original architecture artwork, install `requirements/docs.txt` in a separate environment and run `python scripts/generate_architecture.py`. Pillow is documentation tooling only.

## Security boundary

- Authenticate initial beneficiaries independently. Protect the current checkpoint outside the files and workspace being checked; a local cache is not an independent trust service.
- A machine owner or compromised OS user can alter the application, stored state or local clock. Same-privilege filesystem races and malicious browser extensions are outside the enforced boundary.
- Cooperative locks, atomic writes, bounded reads, client/key checks and loopback Host/Origin/token validation are implemented. They do not replace OS security or independent penetration testing.
- Explicit `--synthetic-demo` bypasses the checkpoint requirement only for demonstrations; evidence carries that trust mode. It does not disable the verification rules.
- Signatures establish cryptographic provenance, not bank execution, independent human approval, regulatory compliance or period completeness.
- Production use still needs independent security review, authoritative bank validation, physical OS/recovery acceptance, signing credentials, merchant sandbox/fulfilment testing and commercial/privacy/support ownership.

[Threat model](./docs/security-model.md) · [Vulnerability disclosure](./SECURITY.md) · [Pilot and audit checklist](./docs/pilot-checklist.md)

## Documentation

| Topic | Guide |
| :--- | :--- |
| Architecture and protocol | [Architecture](./docs/architecture.md) · [Protocol](./docs/protocol.md) · [Trust checkpoints](./docs/trust-checkpoints.md) |
| Installation and Practice | [Distribution](./docs/distribution.md) · [Practice onboarding](./docs/practice-onboarding.md) · [CLI usage](./docs/usage.md) |
| Operations | [Backup/recovery](./docs/backup-recovery.md) · [Incident response](./docs/incident-response.md) · [Support](./docs/support.md) |
| Privacy and commercial boundaries | [Data protection](./docs/data-protection.md) · [Licensing](./docs/licensing.md) |
| Engineering continuity | [Project state](./docs/PROJECT-STATE.md) · [Agent instructions](./AGENTS.md) |

---

Built by [Sulaiman Balogun](https://github.com/SativusCrocus) · [Apache-2.0](./LICENSE)
