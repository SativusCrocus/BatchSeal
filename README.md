<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/wordmark-dark.svg">
  <img src="./assets/wordmark-light.svg" alt="BatchSeal — Payment file integrity" width="420">
</picture>

# Verify the payment file, not just its format.

**BatchSeal is a local cryptographic verification gate for outbound payment batches.** It checks the file against a signed beneficiary registry, flags suspicious changes, and produces audit evidence bound to the exact bytes being reviewed.

`v0.3.0` &nbsp;·&nbsp; `Python 3.10+` &nbsp;·&nbsp; [Apache-2.0](./LICENSE) &nbsp;·&nbsp; Security prototype

[Quick start](#quick-start) · [Verification mechanism](#verification-mechanism) · [Formats](#payment-formats) · [Security boundary](#security-boundary) · [CLI reference](./docs/usage.md)

---

A syntactically valid payment file can still contain a substituted bank account. Traditional format checks cannot establish that the destination is the previously approved beneficiary.

**BatchSeal compares what was exported with what was approved.** It operates immediately before release, without connecting to a bank, moving funds, or requiring bank credentials.

## Quick start

```bash
git clone https://github.com/SativusCrocus/BatchSeal.git
cd BatchSeal
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
batchseal ui
```

Open **http://127.0.0.1:8765** for the local desktop interface. Use synthetic payment files for evaluation. The [CLI walkthrough](./docs/usage.md) covers registry creation, pre-flight, dual approval, certificates and annual evidence packs.

## Verification mechanism

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/verification-dark.svg">
  <img width="100%" src="./assets/verification-light.svg" alt="Verification boundary: outbound payment file and signed payee registry enter ten deterministic controls, yielding a pass, hold or block decision and optional signed certificate">
</picture>

The architecture separates **approved payee state**, **deterministic checks**, and **verifiable evidence**.

1. **Bind** — An organisation-keyed HMAC-SHA256 fingerprint identifies a rail, bank and account combination without storing its full bank account number in the registry.
2. **Authorise** — Distinct Maker and Approver keys sign changes to the hash-linked payee history. Encrypted keystores use Scrypt and AES-256-GCM.
3. **Verify** — The engine checks registry integrity, payment structure, known account fingerprints and ten deterministic risk signals.
4. **Seal** — An optional Ed25519 audit certificate records the payment file SHA-256, registry head, decision and findings summary.

A valid signature establishes integrity relative to a trusted signer. It does not establish the original beneficiary's legitimacy or authorise a bank transfer.

### Decision contract

| Result | Meaning | Exit |
| :--- | :--- | ---: |
| `PASS` | No finding under the implemented checks | 0 |
| `HOLD_FOR_APPROVAL` | Findings require human review | 1 |
| `BLOCK_FAIL_CLOSED` | Critical finding; do not release | 2 |

## Three ways to use BatchSeal

| Surface | Scope | Entry point |
| :--- | :--- | :--- |
| **Core CLI** | Local multi-rail inspection, signed payee registry, pre-flight, signed certificates | [CLI commands](./docs/usage.md) |
| **Local Pro** | Loopback-only desktop interface for vaults, approvals and evidence pack export | `batchseal ui` |
| **Browser Inspector** | Stateless client-side format checks for NACHA, Bacs and ISO 20022 | [Open source file](./web_inspector/index.html) |

The browser inspector is **not** the full pre-flight engine: it does not compare payment destinations against the approved registry. Open locally in a modern browser supporting Web Crypto.

### New in v0.3.0

- **Annual evidence packs**: signed ZIP manifests, registry history, certificates and printable HTML summaries; independently checkable with `batchseal verify-pack`.
- **Local desktop UI**: payment inspection, pre-flight, vault setup, maker/approver proposal flow and evidence export.
- **Offline entitlement primitives**: local trial and Ed25519-signed grace-token validation. Live subscription-provider integration and device-limit enforcement are not implemented.

## Payment formats

Five parser families span the US, UK, Europe, Australia and Canada.

| Format | Market | Parser identifier |
| :--- | :--- | :--- |
| NACHA ACH | US | `NACHA` |
| Bacs Standard 18 | UK | `UK_BACS_STD18` |
| ISO 20022 pain.001 | UK / EU | `ISO20022_PAIN001` |
| Direct Entry ABA | Australia | `AU_ABA` |
| CPA-005 EFT | Canada | `CA_CPA005` |

For UK modulus validation, provide a legitimate bank-supplied `valacdos.txt` via `--valacdos`. Bundled synthetic modulus data is for testing; unlisted codes receive structural rather than complete bank-specific checks. Parser coverage must be verified against the actual bank formats in use.

## Detection rules

| Rule | Signal | Default handling |
| :--- | :--- | :--- |
| R01 | Approved account substituted | Block |
| R02 | New or unenrolled payee | Hold |
| R03 | Distinct beneficiaries with a shared account | Block |
| R04 | Lookalike beneficiary identity | Block |
| R05 | Amount outlier | Hold |
| R06 | Split payment crossing an approval threshold | Hold |
| R07 | Duplicate payment obligation | Hold |
| R08 | Dormant beneficiary reactivation | Hold |
| R09 | Format, checksum or rail-specific validation issue | Block / Hold |
| R10 | Invalid registry signature or hash chain | Block |

[Inspect the implementation →](./batchseal/engine/preflight.py)

## Reproducible verification

```bash
python -m unittest discover -s tests -v
sha256sum -c SHA256SUMS.txt
```

The v0.3.0 [test suite](./tests) exercises representative synthetic multi-rail batches, account substitutions, the localhost API and evidence-pack workflow, and offline licence-token validation. The earlier v0.1.0 benchmark remains accessible in Git history; v0.3.0 does not claim the same coverage.

CI is configured for Python 3.10, 3.11 and 3.12 and generates a CycloneDX software bill of materials on the Python 3.11 job. [Review the workflow runs](https://github.com/SativusCrocus/BatchSeal/actions).

<details>
<summary><strong>Repository map</strong></summary>

```text
batchseal/
  parsers/       Payment rail decoding and checksums
  crypto/        Fingerprinting, signatures, encrypted keys
  engine/        Signed registry and pre-flight rules
  audit/         Certificates and evidence packs
  desktop/       Loopback-only Web UI
  licensing/     Offline entitlement primitives
  cli.py         Command-line entry point
web_inspector/   Standalone browser inspector
tests/           Synthetic regression tests
docs/            Local usage guide
```

</details>

## Security boundary

> [!IMPORTANT]
> BatchSeal v0.3.0 is an early-stage security prototype, not an independently audited payment control or bank-certified system. Do not use real payment files until the security and integration boundaries are independently reviewed.

- **Trust anchors.** Verify seed beneficiaries independently. Pin trusted approver keys and the latest registry head outside the supplied file to resist registry replacement and rollback.
- **Release integrity.** The operator must ensure the reviewed file's exact bytes are the ones uploaded. A valid pre-flight decision alone cannot prevent a later swap or a bypassed workflow.
- **Local does not mean secure.** Passphrases in CLI arguments, loopback API authentication and origin checks, file-path restrictions, and untrusted browser rendering require further hardening.
- **Evidence is not a compliance guarantee.** A signed pack can support audit workflows but does not prove period completeness, legal compliance, or the authorisation of a payment.

No cloud uploads or bank credentials are required by the local core. Protect payment files, keystores, reports and registry metadata; they are not anonymous datasets. For usage and limitations, see the [local guide](./docs/usage.md).

---

**BatchSeal** · Built by [Sulaiman Balogun](https://github.com/SativusCrocus).

[Source](./batchseal) · [Tests](./tests) · [License](./LICENSE)
