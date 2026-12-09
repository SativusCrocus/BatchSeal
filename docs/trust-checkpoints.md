# Independently reviewed trust checkpoints

The registry's signatures are not an independent trust root. A v1 checkpoint pins its original
Maker, Approver and Recovery public identities, organisation and exact latest event hash.
Replacement/rollback detection depends on an independently authenticated, current, protected pin.

`batchseal checkpoint --lockfile vault/payees.lock.json` exports a candidate only. Never regenerate
and automatically trust it from an untrusted registry. Review keys and beneficiaries independently,
keep the current pin outside the vault, and supply it through `--trust-checkpoint`. Missing pins
now BLOCK by default. Unpinned evaluation requires `--synthetic-demo` and is labelled in evidence.

The Practice UI exports a candidate and separately imports a reviewed JSON file with typed client
confirmation. It caches a reviewed copy under workspace `practice/trust`, separate from the client
vault. This is not OS-protected independent storage: the operator's external copy is the trust source.
Every approved change/rotation invalidates the old pin. Newer and older registry heads both fail until
explicit review. Restores require a current external checkpoint and never install a new trusted pin
silently. See security-model.md for malicious same-OS-user and filesystem race limitations.

Certificate verification supports `--trusted-approver` and `--trusted-head`. Packs bind each signed
certificate to the active Approver at its historical registry head, including key rotations. Default
signature verification without pins means integrity only, not independent identity authentication.
