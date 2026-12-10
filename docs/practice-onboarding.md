# UK practice pilot onboarding

Use synthetic clients and files exclusively until independent validation and release approval.
A pilot owner, security reviewer, Maker, Approver and Recovery custodian should be named. Roles
may be evaluated on one machine but that does not establish independent human authorisation.

1. Follow distribution.md, select a private local workspace and open the loopback UI. Stop it
   when finished. Create a synthetic client with a stable lowercase slug and 12+ character
   role passphrases. Keep Recovery material separately and protect the device with disk encryption.
2. Download the synthetic UK CSV from Overview. In Beneficiaries, use INV1, Example Supplies,
   sort code 123456, account 12345678 and a 101-penny baseline. Record a synthetic reviewer.
3. Maker proposes. Approver loads the blinded proposal, checks the name, masked account,
   fingerprint and verification record, then countersigns. Full account verification must occur
   independently before the proposal; masked display cannot authenticate the original account.
4. Export the checkpoint candidate. Have the reviewer authenticate the keys and beneficiary
   state through an independent channel, then keep the current copy in separately protected
   storage. Import that reviewed file and type the client slug. Never auto-approve a candidate.
5. Verify the sample CSV using the explicit Bankline profile. A current checkpoint and matching
   enrolled beneficiary should PASS under implemented checks. Change the synthetic account and
   verify again: it must BLOCK. Missing/stale checkpoint also BLOCKS. Rechecking identical bytes
   is held as a duplicate; investigation never changes the original recorded decision.
6. Add an incident note without account details, export signed evidence with the Approver key,
   and verify it against the external checkpoint using the CLI. Create a second client and
   confirm its keys, beneficiaries and history are distinct.
7. Download an encrypted backup with a separate passphrase. Archive the original, then test restore into an unused slug,
   supply the current external checkpoint, then explicitly import the reviewed checkpoint again.
8. Archive/unarchive the client using typed confirmation. Archiving preserves data and disables
   mutations and verification. It is not deletion. Apply the agreed retention schedule separately.

UK CSV adapters implement synthetic profile mappings, not bank-certified export layouts.
Reference fields are treated as payee IDs; confirm that the intended bank/accounting export
uses stable beneficiary identifiers rather than a changing invoice reference. Otherwise use
an explicitly reviewed mapping before enrolment. Bacs Standard 18 and ISO 20022 coverage is
partial and needs authoritative bank-specific conformance fixtures. The modulus helper does
not implement the complete UK exception/substitution specification. Never describe a structural
pass or sample modulus result as full bank account validation. See pilot-checklist.md.
