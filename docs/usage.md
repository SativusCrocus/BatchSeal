# BatchSeal — Local usage

## 1. Install locally

Requires Python 3.10 or newer and the two declared dependencies, `cryptography` and `defusedxml`.

```bash
git clone https://github.com/SativusCrocus/BatchSeal.git
cd BatchSeal
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

## 2. Launch the local desktop interface

```bash
batchseal ui
```

Open **http://127.0.0.1:8765** in your browser. The server binds to loopback, not a public network interface. Use synthetic data only and stop the server when finished. No browser upload to a remote service is required.

For stateless inspection without the Python application, open [`web_inspector/index.html`](../web_inspector/index.html) in a modern browser supporting Web Crypto. The standalone inspector covers NACHA, Bacs and ISO 20022 only; it does not check the approved payee registry.

## 3. Inspect and validate a synthetic payment file

```bash
batchseal inspect payroll.ach
batchseal validate payroll.ach
```

The examples below assume locally generated, synthetic test data. Do not send real payment files or private keys to the repository.

## 4. Establish a verified payee registry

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

## 5. Run pre-flight and issue an audit certificate

```bash
batchseal preflight payroll.ach --lockfile ./vault/payees.lock.json \
  --maker-key ./vault/maker.key.json --maker-passphrase "DEMO_MAKER_ONLY" \
  --approver-key ./vault/approver.key.json --approver-passphrase "DEMO_APPROVER_ONLY" \
  --approver-name "Demo Controller" \
  --cert-out ./batch.cert.json --html-out ./batch.cert.html
```

## 6. Verify independently

```bash
batchseal verify-cert ./batch.cert.json --file payroll.ach
```

The verifier checks the certificate signature and optional exact payment-file digest. An independent verifier must also establish that the included public key belongs to the intended, trusted approver.

## 7. Change an approved payee

Use the signed proposal workflow rather than editing the registry manually:

```bash
batchseal propose-change --help
batchseal approve-change --help
```

The Maker proposes a change; a separate Approver countersigns it. Any out-of-band verification claimed by an operator still requires an actual, independent verification process.

## 8. Export and verify an annual evidence pack

Place signed `*.cert.json` files in a local certificates directory before exporting.

```bash
batchseal export-pack --lockfile ./vault/payees.lock.json \
  --certs-dir ./certs --out ./annual-pack.zip \
  --approver-key ./vault/approver.key.json \
  --approver-passphrase "DEMO_APPROVER_ONLY" --period FY2026

batchseal verify-pack ./annual-pack.zip
```

The archive is designed to allow offline integrity checks of the manifest, listed files, registry and included certificates. A reviewer must still establish trusted approver identities, ensure the relevant period is complete, and verify the underlying payment-file digests where available.


> Use synthetic data for evaluation. See the [security boundaries](../README.md#security-boundary) before operational use.

## 9. Try a synthetic UK bank CSV

```bash
python scripts/generate_demo_fixtures.py --out-dir demo_run
batchseal inspect demo_run/demo_uk_bankline.txt --rail UK_CSV_NATWEST_BANKLINE
batchseal validate demo_run/demo_uk_bankline.txt --rail UK_CSV_NATWEST_BANKLINE
```

Use explicit profile selection for Barclays.Net, Lloyds, HSBCnet and Santander. Do not rely on CSV auto-detection to identify those layouts. Complete bank-specific validation requires genuine, authorised format specifications and modulus data. The fixture generator produces synthetic payment files only.

## 10. Practice vault manager

The [Python API](../batchseal/engine/practice.py) provisions separate per-client vault directories, three role keys and independently generated HMAC keys. Its default client count cap is 25. This is a library-level component; the archive does not include a full practice management UI or CLI command.

Use synthetic client names and controlled local directories for testing. Client isolation does not establish secure operating-system separation.
