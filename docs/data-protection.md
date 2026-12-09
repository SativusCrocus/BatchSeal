# Data protection and retention operating procedure

This is an implementation inventory and proposed pilot procedure, not a compliance assertion.
The deploying organisation must determine its legal roles, lawful purpose and required notices.

Payment files are read locally and are not retained by the Practice service. Names/references,
masked accounts, HMAC fingerprints, registry events, payment-file digests, findings, operator
notes, encrypted keys and signed certificates remain in client vaults. These can be personal or
confidential data; pseudonymisation is not anonymisation. Full identifiers may still be entered
in free-text notes; operators must avoid doing so. Encrypted backups include sensitive metadata.
No telemetry, bank credentials, cloud payment processing or automatic support upload exists.
Optional future licensing sends only a random installation ID, licence key and generic app title;
merchant records and commercial contact details require their own notice and retention policy.

Before pilot: record the purpose, responsible owner, who may access each machine, backup
locations and a written retention schedule. Use synthetic data only. For a future live deployment,
obtain qualified privacy review and decide retention from actual business/legal requirements;
no universal statutory retention period is asserted here.

Monthly or at pilot close, the owner reviews retained clients and history. Export required signed
evidence and current external checkpoints, verify recovery, then archive clients no longer active.
Archive is reversible and preserves all records. To delete, stop BatchSeal, obtain recorded approval
from the data owner, identify the exact client directory under `practice/clients/<slug>`, and delete
it together with its index entry, cached checkpoint, exports and backups under the approved process.
Never delete a shared practice root to remove one client. Take a recovery backup only if retention
permits it. Deletion is manual and intentionally not exposed as an unconfirmed dashboard action.

Record what was deleted, by whom and when without copying account data. OS deletion does not
prove SSD/cloud-backup erasure; use the organisation's storage sanitisation and encryption-key
retirement procedure. Check backups, synced folders, support copies, browser downloads and recycle
bins. Do not place workspaces on shared/synchronised folders without separately assessed controls.
