# Responsible vulnerability disclosure

Do not test BatchSeal against real bank accounts, customer payments or systems without permission.
Use synthetic files. Report vulnerabilities privately through the repository's GitHub Security
Advisory “Report a vulnerability” route if enabled. If it is unavailable, open an issue requesting
a private security contact without disclosing exploit details, secrets or financial data. The
maintainer must establish and publish a monitored private contact before a commercial pilot.

Include affected commit/version, OS, synthetic reproduction, expected/observed behaviour and
impact. Do not attach private keys, passphrases, customer names or real payment files. Preserve
evidence privately. Coordinate disclosure timing with the maintainer; no response-time guarantee,
bug bounty, legal safe harbour or independent audit is promised by this policy.

The recovery branch is an evaluation candidate. Production use remains blocked pending review,
parser conformance, distribution validation and explicit release approval. See docs/PROJECT-STATE.md.
