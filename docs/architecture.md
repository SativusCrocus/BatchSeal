# BatchSeal architecture

[Animated trace](../web_inspector/assets/architecture.gif) · [Static SVG](../web_inspector/assets/architecture.svg)

The diagram follows a synthetic account-substitution case. Its moving markers represent local data flow. It does not depict uploads to a remote service or movement of funds.

## Trust before comparison

The operator chooses a client. The Practice API derives its storage paths and validates a session-bound client context and expected registry head. Client-specific Maker, Approver and Recovery signing identities are separate, as is the HMAC key used to fingerprint accounts.

The engine validates signed registry history and active identities against the independently protected current checkpoint. Default verification blocks if that checkpoint is absent or inconsistent. A signed registry alone does not establish independent original beneficiary trust. Explicit synthetic mode is separately labelled in evidence.

The checkpoint in the application workspace is a convenience cache. Operators must separately authenticate and protect its source. The diagram's external checkpoint box represents this operational boundary, not a remote BatchSeal server or hardware trust service.

## Local payment evaluation

After trust validation, a selected parser converts bounded payment bytes into entries. An organisation-keyed HMAC-SHA256 binds the rail, bank and account identity. The engine compares these fingerprints and other entry attributes against approved payee state using ten deterministic rules.

The illustrative changed-account case triggers `R01_ACCOUNT_CHANGED`, a critical finding, and returns `BLOCK_FAIL_CLOSED`. With no critical findings, other findings produce `HOLD_FOR_APPROVAL`; no findings produces `PASS`. None of these results initiates or authorises a bank transfer. The operator enforces the result through their existing release process and protects the exact reviewed file bytes.

Optional Approver-signed evidence binds the file SHA-256, registry head, decision and trust mode. A block can itself be recorded in signed evidence; a signature is not a pass. Practice history stores reports and file hashes, not the raw payment files.

## Separate surfaces

The public Vercel site serves static assets. Its inspector performs selected syntax/checksum checks in the visitor's browser and has no trusted registry or access to local client vaults. Its CSP prohibits remote connections. It is not a hosted Practice engine.

Signed offline entitlements control commercial conveniences such as provisioning and new signed evidence. They are not consulted by the deterministic payment engine. Expired or unavailable commercial state preserves safety checks and findings. Live checkout and merchant fulfilment remain disabled.

Recovery uses the Recovery identity plus a surviving signing role. Encrypted restoration requires an independently supplied checkpoint, and the original must be archived before its identities can be active in a restored vault. Two signing identities do not by themselves prove two independent human operators.

## Source map

| Responsibility | Implementation |
| :--- | :--- |
| Local HTTP request boundary | [desktop/server.py](../batchseal/desktop/server.py) |
| Client context and Practice operations | [desktop/practice.py](../batchseal/desktop/practice.py) |
| Registry signatures and trust | [engine/lockfile.py](../batchseal/engine/lockfile.py) |
| Decisions and findings | [engine/preflight.py](../batchseal/engine/preflight.py) |
| Rail parsing | [parsers](../batchseal/parsers) |
| Certificates and evidence packs | [audit](../batchseal/audit) |
| Offline commercial state | [licensing/offline.py](../batchseal/licensing/offline.py) |
| Public inspector | [web_inspector](../web_inspector) |

## Artwork and accessibility

The GIF uses a six-stage trace and loops after holding the final evidence state. The static SVG shows the complete structure without motion. The website and README use a reduced-motion picture source, and provide a direct static link. The prose above carries the same information without relying on colour or animation.

Regenerate both assets with `python scripts/generate_architecture.py` in an environment containing `requirements/docs.txt`. The renderer uses system Arial or DejaVu Sans fonts with a fallback; font differences may change raster output across hosts. These are original code-generated illustrations, not runtime application dependencies.

See the [security model](security-model.md) for same-OS-user, filesystem-race, key-custody and evidence limitations. Independent review remains a production gate.
