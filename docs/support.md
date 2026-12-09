# Customer and pilot support

Commercial support staffing, private contact and service terms must be established before sale.
No support SLA is claimed. Use repository issues only for reproducible synthetic software defects;
security issues follow SECURITY.md. Do not upload payment files or screenshots containing client data.

Collect: `batchseal --version`, OS/CPU and Python version, command or UI action, safe error code,
synthetic reproduction and whether a current external checkpoint exists. Do not collect keystores,
backup passphrases, raw accounts, licence keys or full workspaces. There is no automatic diagnostics
upload. Support personnel cannot authorise payments or certify beneficiary legitimacy.

Common outcomes:
- CHECKPOINT MISSING OR STALE: independently review the intended registry and import the current pin.
- CLIENT_STATE_CHANGED: reselect the same client, review its head and repeat the intended operation.
- OPERATION_REJECTED: check passphrases, profile, file size, permissions and a possible active writer.
- KEY_DOES_NOT_BELONG_TO_ACTIVE_CLIENT_ROLE: stop and verify client/key identity; do not bypass binding.
- Duplicate file HOLD: inspect the client's previous check and normal payment release records.
- Offline licence expired/revoked: obtain a newer vendor-signed entitlement; Core verification and
  access to existing evidence remain available and all findings are preserved.
- Rotation stage mismatch: follow backup-recovery.md; never copy an arbitrary key over the active key.
