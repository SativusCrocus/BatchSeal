# BatchSeal protocol and safeguards

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/verification-dark.svg">
  <img width="100%" src="../assets/verification-light.svg" alt="Verification boundary: outbound payment file and signed payee registry enter ten deterministic controls, yielding a pass, hold or block decision and optional signed certificate">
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


## Payment formats

Five base payment formats and five UK bank CSV profiles are registered in the local engine.

| Format | Market | Parser identifier |
| :--- | :--- | :--- |
| NACHA ACH | US | `NACHA` |
| Bacs Standard 18 | UK | `UK_BACS_STD18` |
| ISO 20022 pain.001 | UK / EU | `ISO20022_PAIN001` |
| Direct Entry ABA | Australia | `AU_ABA` |
| CPA-005 EFT | Canada | `CA_CPA005` |
| NatWest Bankline CSV/TXT | UK | `UK_CSV_NATWEST_BANKLINE` |
| Barclays.Net CSV | UK | `UK_CSV_BARCLAYS_NET` |
| Lloyds CSV | UK | `UK_CSV_LLOYDS` |
| HSBCnet CSV | UK | `UK_CSV_HSBCNET` |
| Santander CSV | UK | `UK_CSV_SANTANDER` |

Select the CSV profile explicitly using `--rail`; comma-separated files auto-detect as Bankline by default. The supplied adapters implement specific column mappings, and bank export variants require separate conformance testing.

For the partial UK modulus helper, provide an authorised `valacdos.txt` via `--valacdos`. Bundled synthetic modulus data is for testing; unlisted codes receive structural rather than complete bank-specific checks. The helper does not implement the complete UK modulus exception/substitution specification. Parser coverage must be verified against the actual bank formats in use.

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

[Inspect the implementation →](../batchseal/engine/preflight.py)


## Security boundary

> [!IMPORTANT]
> BatchSeal v0.4.0 is an early-stage security prototype, not an independently audited payment control or bank-certified system. Do not use real payment files until the security and integration boundaries are independently reviewed.

- **Trust anchors.** Verify seed beneficiaries independently. Pin trusted approver keys and the latest registry head outside the supplied file to resist registry replacement and rollback.
- **Release integrity.** The operator must ensure the reviewed file's exact bytes are the ones uploaded. A valid pre-flight decision alone cannot prevent a later swap or a bypassed workflow.
- **Local does not mean secure.** Hidden CLI prompts, origin/token checks, client-bound routes and bounded inputs are implemented; malicious same-OS-user attacks and symlink races remain outside the enforced boundary. See security-model.md.
- **Multi-client vaults.** PracticeVaultManager generates separate keys and HMAC keys per client. Client slug/path validation, per-client operation binding and cooperative concurrency locks are implemented; the manager does not establish operating-system multi-tenancy.
- **Evidence is not a compliance guarantee.** A signed pack can support audit workflows but does not prove period completeness, legal compliance, or the authorisation of a payment.

No cloud uploads or bank credentials are required by the local core. Protect payment files, keystores, reports and registry metadata; they are not anonymous datasets. For usage and limitations, see the [local guide](./usage.md).

Current engineering and operating guidance: [project state](PROJECT-STATE.md), [security model](security-model.md), [pilot checklist](pilot-checklist.md).
