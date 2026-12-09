# BatchSeal local usage — 0.5.0rc1

Use synthetic files only. See [installation](distribution.md), [Practice onboarding](practice-onboarding.md)
and [security model](security-model.md). Start with `batchseal ui --workspace /absolute/private/workspace`;
the workspace must already exist. Open `http://127.0.0.1:8765`. The Practice dashboard is the default;
Single vault tools preserves the prior local UI. Stop the server when finished.

The public `web_inspector/index.html` is stateless and separate. It checks selected NACHA/Bacs/ISO
syntax only; it has no private registry access and cannot authorise payment decisions.

## Single-vault CLI

```sh
python scripts/generate_demo_fixtures.py --out-dir demo_run
batchseal inspect demo_run/demo_uk_bankline.txt --rail UK_CSV_NATWEST_BANKLINE
batchseal validate demo_run/demo_uk_bankline.txt --rail UK_CSV_NATWEST_BANKLINE
batchseal init-keys --org-name 'Synthetic Example' --out-dir ./vault
batchseal seed demo_run/demo_uk_bankline.txt --rail UK_CSV_NATWEST_BANKLINE \
  --lockfile ./vault/payees.lock.json --maker-key ./vault/maker.key.json \
  --approver-key ./vault/approver.key.json
batchseal checkpoint --lockfile ./vault/payees.lock.json > checkpoint-candidate.json
```

Passphrases are prompted without echo on a terminal. New interactive keys require confirmation
and at least 12 characters. Do not put real passphrases into shell arguments; compatibility flags
exist only for synthetic automation. A non-interactive command without required secrets fails closed.
Do not seed an unverified batch. Seeding requires an empty registry, clean nonempty input and at most
200 entries; use reviewed incremental proposals for larger registries.

Independently review the candidate and store an authenticated current copy outside the vault.
Then:

```sh
batchseal preflight demo_run/demo_uk_bankline.txt --rail UK_CSV_NATWEST_BANKLINE \
  --lockfile ./vault/payees.lock.json --maker-key ./vault/maker.key.json \
  --trust-checkpoint /trusted/reviewed-checkpoint.json \
  --approver-key ./vault/approver.key.json --approver-name 'Synthetic Reviewer' \
  --cert-out ./batch.cert.json --html-out ./batch.cert.html
batchseal verify-cert ./batch.cert.json --file demo_run/demo_uk_bankline.txt \
  --trusted-approver '<independently trusted active public key>' --trusted-head '<reviewed head>'
```

Missing/mismatched checkpoints block. `--synthetic-demo` explicitly opts into unpinned evaluation;
its trust label is embedded in certificates. PASS is no finding under the implemented checks, never
bank authorisation. Exit codes are 0 PASS, 1 HOLD, 2 BLOCK/rejected operation.

Use `batchseal propose-change --help` and `batchseal approve-change --help` for separate Maker/
Approver file exchange. Approve only independently verified details. Review and replace the external
checkpoint after every registry change or key rotation. Practice Trust & recovery supports rotation
with Recovery plus the surviving role and recovery of an interrupted committed rotation.

## Evidence and entitlement administration

```sh
batchseal export-pack --lockfile ./vault/payees.lock.json --certs-dir ./certs \
  --out ./pilot-evidence.zip --approver-key ./vault/approver.key.json --period 'Synthetic pilot'
batchseal verify-pack ./pilot-evidence.zip --trust-checkpoint /trusted/reviewed-checkpoint.json
batchseal license --help
```

Without trusted signer/head inputs, `verify-cert` establishes self-consistent signature integrity
only. Pack verification without a checkpoint similarly does not independently establish trust.
Evidence contains names and masked/fingerprinted accounts: handle it as confidential, not anonymous.
A pack is not proof of complete period coverage. Legacy certificates lacking a trust label are
rendered LEGACY_UNPINNED. See [licensing](licensing.md) and [backup/recovery](backup-recovery.md).
