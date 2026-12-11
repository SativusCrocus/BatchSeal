# Security and threat model

## Assets and boundaries

Assets: exact payment bytes; organisation HMAC keys; Maker, Approver and Recovery private
keys; current external trust checkpoint; beneficiary history; incident notes and evidence.
The adversary may substitute payment files, modify/replace/replay registry or proposal files,
submit malformed inputs, present an untrusted evidence archive or entice the browser to call
loopback. Security checks use deterministic local code. No bank connection exists.

A valid checkpoint binds original public identities, organisation and exact current head.
Unpinned preflight blocks by default. Explicit synthetic mode carries its label in signed
certificates. Checkpoint import requires an exact match and explicit client confirmation;
the workspace copy is a convenience cache, not an independently protected trust service.
An operator must authenticate and protect the current external copy. A compromised OS user
can replace the workspace, program, cache or clock. This is outside the enforced boundary.

Maker and Approver signatures are distinct cryptographic identities, not proof of two human
operators or authentic callbacks. The local UI is a shared OS operator workspace, not secure
multi-user tenancy. Use OS accounts/device separation and independently verified beneficiary
onboarding procedures before any real-world deployment. Independent review is a release blocker.

## Implemented controls

- Default fail-closed trust; active Maker binding; validated signed event schemas, key rotations,
  exact checkpoint comparison, stale writer rejection and replay-resistant proposal sequencing.
- Private atomic JSON/byte replacements, fsync, cooperative locks, bounded regular-file reads
  rejecting final symlinks. Client routes derive paths from validated slugs, reject symlink
  components and require session/client context and expected registry head.
- Exact loopback Host, same-origin POST, per-process token, no CORS grants, no-cache HTML,
  framing denied, 16 MiB requests, 8 MiB payment files, four worker slots and socket timeouts.
- Practice API paths are unavailable through legacy arbitrary-path APIs. Switching clears
  browser secrets/results, stale asynchronous selection responses are discarded, and writes
  use client context. Public inspector has no connection permissions and cannot verify registry trust.
- Scrypt/AES-GCM keystores, bounded KDF parameters, hidden terminal prompts. New Recovery
  keystores retain the HMAC key for Maker recovery. Recovery requires the surviving role.
- Input validation, exact penny amounts for supported ISO currencies, fixed-record trailer
  ordering, no empty successful public parser results. At most 10,000 entries/events and
  50,000 lookalike comparisons per check. Legacy batch seeding is capped at 200 entries;
  use incremental reviewed enrolment for larger registries. Limits reject, never silently truncate.
- Signed certificate trust context, active/historical Approver binding, all pack members bound,
  rendered summary rechecked, compressed and expanded archive size limits. No raw payment
  file persistence in Practice history. Notes may contain operator-entered personal data.

## Residual risks and explicit limitations

Same-privilege filesystem substitution races are not fully eliminated across all desktop OSes;
path validation plus final no-follow reads does not form a sandbox against an active local
attacker. Secure OS permissions, disk encryption and process/device controls remain necessary.
Root/admin compromise and browser extensions are outside this control boundary. Python and
browser memory cannot guarantee secret zeroisation. Local history/notes are editable operational
records; only the certificates and registry events have signatures. Evidence does not prove
period completeness, a bank transfer, legal compliance or independent original beneficiary trust.
The exact approved bytes must be delivered to the bank by the operator's existing release control.

Offline entitlement revocations take effect on import or expiry of the signed offline window,
not instantaneously on disconnected machines. Clock/serial rollback is detected relative to
local state; restoring all state or modifying the open-source client bypasses commercial enforcement.
This limitation never changes verification rules. Legacy v1 trials are synthetic compatibility,
not a commercial trust root. No live checkout or merchant fulfilment is enabled.

## Review inventory

Review registry genesis/replacement/rollback, key and HMAC recovery, malformed signed bodies,
HOLD/BLOCK preservation, filesystem symlinks/races, worker exhaustion, archive bombs, HTML
injection, client-context confusion, signed licence replay, dependency provenance and package
install/uninstall. Regression tests cover observed defects; passing tests are not a security audit.
