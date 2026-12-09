# Independently reviewed trust checkpoints (synthetic pilot)

The v1 registry's own signatures are not an independent trust root. A checkpoint
pins the original Maker, Approver and Recovery keys, organisation name and exact
latest event hash. It detects complete registry replacement and rollback only
when the checkpoint is independently authenticated, current and separately stored.

After independently confirming the seed beneficiaries, keys and every change:

    batchseal checkpoint --lockfile vault/payees.lock.json > reviewed-checkpoint.json

Review the resulting JSON and transfer it to independently protected storage.
Never regenerate a checkpoint automatically from an untrusted registry. After
every approved registry update, independently review and replace the checkpoint.
Use the reviewed file with preflight or verify-pack:

    batchseal preflight demo.ach --lockfile vault/payees.lock.json --maker-key vault/maker.key.json --maker-passphrase EXAMPLE --trust-checkpoint /trusted/reviewed-checkpoint.json
    batchseal verify-pack annual.zip --trust-checkpoint /trusted/reviewed-checkpoint.json

The desktop accepts a checkpoint file in its preflight tab. Its API is confined
to the workspace selected at startup (batchseal ui --workspace /path/to/workspace).
Unpinned mode remains available for synthetic demos only. Exact-head checks reject
older and newer heads until a reviewed checkpoint is explicitly provided.
Certificate verification accepts --trusted-approver and --trusted-head.
Pack export/verification also binds each certificate to the Approver at its
registry head, including historical key rotations.

Atomic writes and cooperative exclusive lock files prevent stale registry writers,
key overwrites and concurrent practice-index updates among cooperating processes.
A crash can leave a .write-lock file or incomplete newly provisioned vault; inspect
the disk state and confirm no writer remains before manual recovery. This does not
protect against a malicious process with the same OS privileges, symlink races,
or compromise of the external checkpoint store. No real payments yet.

The CLI still accepts passphrases in arguments; use synthetic credentials until
interactive secret entry and OS-level key protection are reviewed. Commercial
checkout is deliberately disabled.
