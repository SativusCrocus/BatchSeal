<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/cover-dark.svg">
  <img src="./assets/cover-light.svg" alt="BatchSeal v0.4.0 — Verify before money moves. Cryptographic payment file verification, signed payee state, verifiable audit evidence." width="100%">
</picture>

<div align="center">

**A local-first verification gate for outbound payment batches.**

[Quick start](#quick-start) &nbsp;·&nbsp; [v0.4.0 release](#new-in-v040) &nbsp;·&nbsp; [Protocol](./docs/protocol.md) &nbsp;·&nbsp; [CLI guide](./docs/usage.md) &nbsp;·&nbsp; [Security](#security-boundary)

`v0.4.0` &nbsp; `Python 3.10+` &nbsp; [Apache 2.0](./LICENSE) &nbsp; `Security prototype`

</div>

## 0.5.0rc1 engineering candidate

The recovery branch adds a local Practice dashboard, client-bound approval and verification,
independent checkpoint import, incident history, encrypted backup/recovery, key rotation and
signed offline licence lifecycle. Unpinned decisions now block by default; explicit synthetic
mode is labelled in signed evidence. No live checkout or production release is enabled.

[Install on macOS M4 / Windows / Linux](docs/distribution.md) ·
[Practice pilot walkthrough](docs/practice-onboarding.md) ·
[Current implementation and blockers](docs/PROJECT-STATE.md) ·
[Threat model](docs/security-model.md) · [Support](docs/support.md)


---

## The payment integrity gap

A payment file can pass format checks while still directing money to a substituted account. **BatchSeal compares the file being released against signed, previously approved payee state**, not just the structure of the file.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/account-substitution-dark.svg">
  <img src="./assets/account-substitution-light.svg" alt="Illustrative synthetic account substitution: the approved payee and the payment batch have the same supplier ID, but different masked accounts. R01_ACCOUNT_CHANGED blocks the payment batch." width="100%">
</picture>

The example illustrates the R01 account-fingerprint comparison. A critical finding produces `BLOCK_FAIL_CLOSED`; the operator must enforce that decision before uploading to a bank.

No bank credentials, custody of funds or remote payment-file upload are required by the local core.

## Quick start

<details open>
<summary><strong>Install from source</strong></summary>

```bash
git clone https://github.com/SativusCrocus/BatchSeal.git
cd BatchSeal
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

</details>

**Try it with synthetic files.**

```bash
python scripts/generate_demo_fixtures.py --out-dir demo_run
batchseal inspect demo_run/demo_clean_vendor.ach
batchseal ui
```

Open the local interface at **http://127.0.0.1:8765**. For a demonstration of payee enrolment, verification, change approval and signed evidence export, see the [step-by-step CLI guide](./docs/usage.md).

## New in v0.4.0

| Advancement | Implementation |
| :--- | :--- |
| **Five UK bank CSV adapters** | NatWest Bankline, Barclays.Net, Lloyds, HSBCnet and Santander column-mapping profiles, registered alongside the existing five international format parsers. |
| **CSV corruption checks** | Guard against merged sort-code/account strings and detect potential leading-zero loss. |
| **Practice vault manager** | Python API to provision per-client vaults with independently generated signing keys and HMAC keys; default cap of 25 clients. |
| **Reproducible demonstration** | Synthetic file generator and new parser / vault tests; launch-planning materials are kept separately. |

Use `--rail` to select the precise UK bank CSV profile. These adapters are not bank-certified, and the practice manager is not a complete multi-tenant application.

## The verification mechanism

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/verification-dark.svg">
  <img src="./assets/verification-light.svg" alt="The original payment file and dual-signed payee registry converge at the pre-flight engine. The engine produces a pass, hold or block decision and optional Ed25519-signed evidence." width="100%">
</picture>

| Layer | Control |
| :--- | :--- |
| **Bind** | Organisation-keyed HMAC-SHA256 fingerprint for each rail, bank and account combination. |
| **Authorise** | Maker and Approver Ed25519 signatures on hash-linked payee registry changes. |
| **Verify** | Ten deterministic checks for account substitution, new payees, shared destinations, lookalikes, amount outliers, split payments, duplicates, dormancy, format issues and registry integrity. |
| **Seal** | Optional Ed25519 certificate binds the file SHA-256, registry head and decision. Annual evidence packs include a signed manifest. |

[Detailed protocol, rules and trust boundaries →](./docs/protocol.md)

## Product surfaces

| Surface | Purpose | Launch |
| :--- | :--- | :--- |
| **Core CLI** | Multi-format local inspection, registry and pre-flight verification | [CLI guide](./docs/usage.md) |
| **Local Pro** | Loopback UI for vault setup, proposals, pre-flight and evidence pack export | `batchseal ui` |
| **Browser inspector** | Stateless syntax checks for NACHA, Bacs and ISO 20022 | [Live inspector](https://batchseal-inspector.vercel.app/) · [HTML source](./web_inspector/index.html) |
| **Practice** | Multi-client vault provisioning through a Python API | [PracticeVaultManager](./batchseal/engine/practice.py) |

The browser inspector is not the signed-payee verification engine. The UK CSV and practice additions are local code/API features, not a completed bank integration or practice UI. Offline licence-token primitives are present; a live billing integration is not established. See the [hosted checkout setup](./docs/hosted-checkout.md).

## Payment formats

| Core payment formats | UK CSV profiles (v0.4.0) |
| :--- | :--- |
| NACHA ACH — US | NatWest Bankline |
| Bacs Standard 18 — UK | Barclays.Net |
| ISO 20022 pain.001 — UK/EU | Lloyds |
| Direct Entry ABA — Australia | HSBCnet |
| CPA-005 EFT — Canada | Santander |

[Parser identifiers and UK modulus requirements →](./docs/protocol.md#payment-formats)

## Reproducibility

```bash
python -m unittest discover -s tests -v
sha256sum -c SHA256SUMS.txt
```

The supplied tests use synthetic payment entries and cover multi-rail examples, the localhost API, evidence packs, offline licence tokens, a UK Bankline CSV corruption guard and per-client vault key separation. CI targets Python 3.10, 3.11 and 3.12 and generates a CycloneDX SBOM.

[GitHub Actions](https://github.com/SativusCrocus/BatchSeal/actions) · [Test source](./tests) · [Fixture generator](./scripts/generate_demo_fixtures.py)

## Security boundary

> [!IMPORTANT]
> BatchSeal is an early-stage security prototype. It is not independently audited, bank-certified or a guarantee of payment authorisation or regulatory compliance. Evaluate on synthetic files only until the security and integration boundaries have been reviewed.

- Verify the initial beneficiaries independently and pin trusted public keys and the latest registry head outside the files being checked.
- Enforce the pre-flight result and upload the exact reviewed bytes. A local checker cannot prevent a bypassed bank workflow or later file swap.
- Harden loopback request authentication and origin checks, filesystem path handling, secret entry and untrusted browser rendering before real use. Protect local outputs and logs; CSV warnings can contain sensitive identifiers.
- Separate practice client keys and directories do not by themselves establish secure multi-tenancy. Bank CSV layout conformance and operational controls require further testing.

[Security model and limitations](./docs/protocol.md#security-boundary)

---

<div align="center">

**BatchSeal** — Payment integrity, before release.

Built by [Sulaiman Balogun](https://github.com/SativusCrocus) · [Apache 2.0](./LICENSE)

</div>
