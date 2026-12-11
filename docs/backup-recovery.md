# Backup and disaster recovery

Dashboard backups use Scrypt-derived AES-256-GCM with a separate 12+ character passphrase.
They contain encrypted role keystores, registry, pending proposal, history and certificates;
retired encrypted signing keys are included after rotation. Raw payment files and cached trust
pins are excluded. Keep the backup passphrase and current independent checkpoint separately.
The snapshot is bounded at 8 MiB; larger practices must export/retain records under their policy
and require a reviewed larger-backup design rather than silently truncating evidence.

Test quarterly and before upgrades: create backup, restore into an unused slug in an isolated
workspace, supply a separately authenticated current checkpoint, verify registry/head and role
identities, explicitly import the reviewed pin, then run clean/swap synthetic checks. When restoring in the same workspace, archive the original first. A recovery preserves the
same cryptographic identity and only one copy may be active. Unarchiving a duplicate is rejected.
Restore never overwrites an existing client, and a stale checkpoint is rejected. A local copy of a checkpoint
stored beside a backup is not independent rollback protection.

New vault Recovery keystores include the organisation HMAC secret. Maker rotation needs Recovery
and the Approver; Approver rotation needs Recovery and Maker. A staged encrypted key is saved,
then the signed registry rotation is committed, then the active key is replaced while preserving
the prior encrypted key. After rotation independently review/import the new checkpoint.

If interrupted after the registry commit, reselect the client and use “Finish interrupted committed
rotation” with Recovery authentication and typed client confirmation. It promotes only a staged
key matching the signed active identity. If interrupted before commit, it refuses promotion: inspect
the stage and registry on an isolated copy, confirm no writer remains, preserve evidence, and have
the operator remove only the uncommitted stage before retrying. Do not delete locks automatically.

Legacy Recovery keystores from v0.4.0 lack the HMAC secret. A lost Maker cannot be recovered from
those alone: restore its separately secured encrypted Maker backup. No secret is reconstructed or
invented. Loss of both role keys, compromised Recovery, or lost HMAC material requires independently
re-establishing a new registry and trust root. Loss of the backup passphrase is not recoverable here.

Crash locks (`*.write-lock`) fail closed. Stop the server and all writers, inspect the registry,
index and any partially created client against independent checkpoints, take a forensic copy,
then remove only the demonstrably stale lock. Unindexed partial vault directories are never reused
or overwritten automatically. An administrator must investigate and quarantine them first.
