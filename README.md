<div align="center">
  <img src="./assets/batchseal-banner.svg" alt="BatchSeal Core — Verify before you release" width="100%">

  # BatchSeal

  **Local-first cryptographic pre-flight verification and audit evidence for outbound payment batches.**

  Verify payment instructions against an approved payee registry before bank upload, detect suspicious changes, and produce signed, offline-verifiable audit evidence.

  **v0.3.0** · **Python 3.10+** · **Apache-2.0** · **Early-stage security prototype**

  [What’s new](#whats-new-in-v030) &nbsp;·&nbsp; [Architecture](#architecture) &nbsp;·&nbsp; [Payment rails](#payment-rails) &nbsp;·&nbsp; [Detection rules](#detection-rules) &nbsp;·&nbsp; [Quick start](#quick-start) &nbsp;·&nbsp; [Security boundaries](#security-boundaries)

</div>

---

| **5** | **10** | **3** | **0** |
| :---: | :---: | :---: | :---: |
| Payment format families | Deterministic control rules | User interfaces (CLI, desktop, browser) | Bank connections required |

## What's new in v0.3.0

BatchSeal now combines the signed-payee core with a localhost interface, evidence packaging and a standalone browser inspector.

| Component | What it provides |
| :--- | :--- |
| [**Core CLI**](./batchseal/cli.py) | Five payment format families, signed payee registry, ten pre-flight controls and audit certificate verification. |
| [**Local Pro UI**](./batchseal/desktop/server.py) | Loopback-only interface for inspection, vault setup, seeding, pre-flight, two-device proposals and evidence export. |
| [**Annual Compliance Pack**](./batchseal/audit/pack.py) | ZIP containing registry history, signed certificates, printable HTML and a signed manifest for offline verification. |
| [**Browser inspector**](./web_inspector/index.html) | Standalone, stateless client-side inspection of NACHA, Bacs and ISO 20022 files. |
| [**Licensing primitives**](./batchseal/licensing/freemius.py) | Offline local trial and Ed25519-signed grace-token validation, designed for a future Freemius integration. |

The local UI and inspector are prototypes. The inspector is not the full cryptographic pre-flight engine; the licensing module demonstrates entitlement checks, not a live payment or subscription integration.

## Why BatchSeal?

A payment file can be structurally valid and still contain an unauthorised beneficiary, a substituted bank account, or a suspiciously divided payment.

BatchSeal addresses the integrity gap between generating an outbound payment batch and releasing it to a bank. It compares the file against a cryptographically signed payee registry, applies deterministic checks, and produces evidence bound to the **exact bytes of the payment file**.

It operates on local files. It does not connect to a bank, initiate transactions, hold funds, or require bank credentials.

## Architecture

```mermaid
flowchart TD
    A["ERP / Payroll / Accounts Payable"] --> B["Original outbound payment file"]
    B --> C["Parse and validate format"]
    D["Maker · Approver"] --> E["Dual-signed payees.lock.json"]
    E --> F["Verify signatures and hash chain"]
    C --> G["HMAC account matching · R01–R10"]
    F --> G
    G --> H{"Pre-flight decision"}
    H -->|No findings| I["PASS"]
    H -->|Review findings| J["HOLD FOR APPROVAL"]
    H -->|Critical findings| K["BLOCK FAIL CLOSED"]
    I & J & K --> L["Optional Ed25519-signed audit certificate"]
    L --> P["Annual evidence pack"]
    I --> M["Operator releases verified file to bank"]
    classDef input fill:#18394F,stroke:#7BB7D3,color:#fff
    classDef control fill:#18564F,stroke:#79DCC0,color:#fff
    classDef pass fill:#205747,stroke:#8EE5C0,color:#fff
    classDef hold fill:#735326,stroke:#F4CB76,color:#fff
    classDef block fill:#723447,stroke:#F5A4B2,color:#fff
    class A,B,D input
    class C,E,F,G,H,L,P control
    class I,M pass
    class J hold
    class K block
```

### The trust mechanism

| Layer | Implementation |
| :--- | :--- |
| **Payee identity binding** | Organisation-keyed HMAC-SHA256 fingerprints over rail, bank and account identifiers. Masked account details in the registry. |
| **Dual control** | Distinct Maker and Approver Ed25519 keys; signed change proposals can be transferred to a separate approval device. |
| **Tamper evidence** | Ordered SHA-256 hash-linked registry events with signatures verified before pre-flight processing. |
| **Key storage** | Scrypt-derived passphrase encryption using AES-256-GCM. |
| **Key rotation** | Recovery key and surviving keyholder authorise a rotation event through the Python API. |
| **Audit evidence** | Ed25519-signed JSON certificate and printable HTML; binds payment-file digest and registry head. v0.3.0 adds a signed evidence-pack manifest. |

The signature and digest checks establish integrity relative to the supplied keys and registry. They do not, by themselves, establish whether the original beneficiary was legitimate.

## Payment rails

| Market | Format | Parser ID |
| :--- | :--- | :--- |
| United States | NACHA ACH | `NACHA` |
| United Kingdom | Bacs Standard 18 | `UK_BACS_STD18` |
| UK / Europe | ISO 20022 pain.001 (IBAN / UK GBDSC) | `ISO20022_PAIN001` |
| Australia | Direct Entry ABA | `AU_ABA` |
| Canada | CPA-005 EFT | `CA_CPA005` |

Format coverage is prototype-level and depends on the file variants implemented by the [parsers](./batchseal/parsers). Validate representative files and bank-specific rules before operational use.

For UK modulus checks, supply a legitimate local bank-provided `valacdos.txt` using `--valacdos`. The bundled synthetic modulus data is for tests; unlisted codes receive structural checks rather than complete bank-specific validation.

## Detection rules

| ID | Control | Default outcome when triggered |
| :--- | :--- | :--- |
| R01 | Changed account against the signed payee registry | Block |
| R02 | Unverified new beneficiary | Hold |
| R03 | Different payees sharing an account fingerprint | Block |
| R04 | Lookalike / homoglyph beneficiary identity | Block |
| R05 | Abnormal payment amount | Hold |
| R06 | Split payments crossing an approval threshold | Hold |
| R07 | Duplicate payment obligation | Hold |
| R08 | Dormant beneficiary reactivation | Hold |
| R09 | Structural integrity and rail-specific warnings | Block or hold |
| R10 | Invalid registry signature or hash chain | Block |

### Decision contract

| Code | Meaning | CLI exit |
| :--- | :--- | :---: |
| `PASS` | No findings from the implemented controls | `0` |
| `HOLD_FOR_APPROVAL` | Findings require a review | `1` |
| `BLOCK_FAIL_CLOSED` | Critical rule hit | `2` |

A PASS is a technical result for the checks performed, not a guarantee that the payment is safe or authorised. BatchSeal must be incorporated into an enforced release procedure; it cannot stop an operator bypassing the CLI.

## Quick start

### 1. Install locally

Requires Python 3.10 or newer and the two declared dependencies, `cryptography` and `defusedxml`.

```bash
git clone https://github.com/SativusCrocus/BatchSeal.git
cd BatchSeal
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

### 2. Launch the local desktop interface

```bash
batchseal ui
```

Open **http://127.0.0.1:8765** in your browser. The server binds to loopback, not a public network interface. Use synthetic data only and stop the server when finished. No browser upload to a remote service is required.

For stateless inspection without the Python application, open [`web_inspector/index.html`](./web_inspector/index.html) in a modern browser supporting Web Crypto. The standalone inspector covers NACHA, Bacs and ISO 20022 only; it does not check the approved payee registry.

### 3. Inspect and validate a synthetic payment file

```bash
batchseal inspect payroll.ach
batchseal validate payroll.ach
```

The examples below assume locally generated, synthetic test data. Do not send real payment files or private keys to the repository.

### 4. Establish a verified payee registry

```bash
batchseal init-keys --org-name "Example Organisation" --out-dir ./vault \
  --maker-passphrase "DEMO_MAKER_ONLY" \
  --approver-passphrase "DEMO_APPROVER_ONLY" \
  --admin-passphrase "DEMO_RECOVERY_ONLY"

batchseal seed payroll.ach --lockfile ./vault/payees.lock.json \
  --maker-key ./vault/maker.key.json --maker-passphrase "DEMO_MAKER_ONLY" \
  --approver-key ./vault/approver.key.json --approver-passphrase "DEMO_APPROVER_ONLY"
```

Only seed from an independently verified batch. The example passphrases are placeholders for local test use and are not suitable for real keys. CLI arguments may be visible to shell history and process inspection; secure passphrase entry is needed before operational deployment.

### 5. Run pre-flight and issue an audit certificate

```bash
batchseal preflight payroll.ach --lockfile ./vault/payees.lock.json \
  --maker-key ./vault/maker.key.json --maker-passphrase "DEMO_MAKER_ONLY" \
  --approver-key ./vault/approver.key.json --approver-passphrase "DEMO_APPROVER_ONLY" \
  --approver-name "Demo Controller" \
  --cert-out ./batch.cert.json --html-out ./batch.cert.html
```

### 6. Verify independently

```bash
batchseal verify-cert ./batch.cert.json --file payroll.ach
```

The verifier checks the certificate signature and optional exact payment-file digest. An independent verifier must also establish that the included public key belongs to the intended, trusted approver.

### 7. Change an approved payee

Use the signed proposal workflow rather than editing the registry manually:

```bash
batchseal propose-change --help
batchseal approve-change --help
```

The Maker proposes a change; a separate Approver countersigns it. Any out-of-band verification claimed by an operator still requires an actual, independent verification process.

### 8. Export and verify an annual evidence pack

Place signed `*.cert.json` files in a local certificates directory before exporting.

```bash
batchseal export-pack --lockfile ./vault/payees.lock.json \
  --certs-dir ./certs --out ./annual-pack.zip \
  --approver-key ./vault/approver.key.json \
  --approver-passphrase "DEMO_APPROVER_ONLY" --period FY2026

batchseal verify-pack ./annual-pack.zip
```

The archive is designed to allow offline integrity checks of the manifest, listed files, registry and included certificates. A reviewer must still establish trusted approver identities, ensure the relevant period is complete, and verify the underlying payment-file digests where available.

## Testing and reproducibility

The supplied v0.3.0 test suite covers representative synthetic clean and altered payment batches across the five format families, the localhost UI and evidence-pack workflow, and offline licensing-token checks. Earlier test coverage remains in the Git history; no equivalence to the previous 28-scenario benchmark is asserted.

```bash
PYTHONPATH=. python3 -m unittest discover -s tests -v
sha256sum -c SHA256SUMS.txt
```

The [CI workflow](./.github/workflows/ci.yml) is configured for Python 3.10, 3.11 and 3.12 and defines CycloneDX SBOM and checksum artifact generation. The checks are provided for reproducible validation; their presence is not an independent security audit.

## Project structure

```text
BatchSeal/
├── batchseal/
│   ├── parsers/          # Five payment format parsers and checksums
│   ├── crypto/           # HMAC, Ed25519 and encrypted keystores
│   ├── engine/           # Dual-signed registry and ten pre-flight rules
│   ├── audit/            # Signed certificates and annual evidence packs
│   ├── desktop/          # Loopback-only local interface
│   ├── licensing/        # Offline entitlement primitives
│   ├── models.py         # Normalised payment and report data
│   └── cli.py            # Local command-line interface
├── web_inspector/         # Standalone browser inspector
├── tests/                 # Synthetic multi-rail, UI and licensing tests
├── assets/                # README visual identity
├── .github/workflows/    # CI and SBOM configuration
├── SHA256SUMS.txt        # Repository content checksums
├── pyproject.toml
└── LICENSE
```

## Security boundaries

> [!IMPORTANT]
> BatchSeal v0.3.0 is an early-stage security prototype. It is not independently audited, bank-certified, or a replacement for beneficiary verification, payment authorisation and bank-side controls.

- **Trusted initial state:** the organisation must independently verify seed beneficiaries and protect the trusted registry keys and HMAC key.
- **Rollback and replacement resistance:** an internally valid historical registry or self-signed certificate can still be substituted. Anchor trusted public keys and the current registry head outside the file being checked.
- **Release boundary:** verify the exact bytes that are uploaded and prevent a file swap after pre-flight. BatchSeal does not control the bank upload.
- **Sensitive data:** raw payment files contain account information; passphrases, keys and reports require secure handling. The registry and certificates are not anonymous datasets.
- **Desktop and browser security:** loopback binding is not a substitute for request authentication, origin checks, safe file-path handling or robust untrusted-input rendering. These interfaces require independent security testing.
- **Licensing:** payment-provider integration, device limits and trial-reset resistance are not established by the offline token primitives.
- **Operational hardening:** bank-specific format conformance, secure secret entry, persistent cross-batch history, separation of custody, policy calibration and adversarial independent review need further validation.

The tool provides technical controls and evidence for governance workflows, not a regulatory compliance guarantee, a liability transfer, or fraud indemnification.

---

<div align="center">

**BatchSeal** · Payment integrity, before release.

[Source code](./batchseal) &nbsp;·&nbsp; [Test suite](./tests) &nbsp;·&nbsp; [Apache License 2.0](./LICENSE)

Created by [Sulaiman Balogun](https://github.com/SativusCrocus).

</div>
