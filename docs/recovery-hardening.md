# Production hardening: first recovery pass

This branch addresses three concrete gaps found in v0.4.0 without changing the
payment decision contract or enabling billing.

- UK CSV: recognised header only, strict CSV parsing, explicit positive exact
  GBP penny amounts (up to 15 whole digits), strict account/sort-code syntax,
  no empty successful batch, and no raw bank details in leading-zero warnings.
  These remain unverified bank layout profiles, not bank certification.
- Practice vaults: lowercase bounded slugs, no reserved device names, reject
  symlinked client parent and refuse to overwrite existing vault directories.
- Desktop: exact loopback Host, reject foreign browser Origin, per-process
  session token for POST, JSON content type and 16 MiB request limit.
  Use http://127.0.0.1:8765 (not localhost) and retrieve the session token
  from the local HTML for scripted API use. This is not user authentication.

Remaining release blockers: externally pinned registry head and trust anchors,
filesystem path allowlisting and symlink race protection, safe key lifecycle
and atomic registry writes, concurrent practice provisioning/index updates,
independent security review and bank format conformance, and verified
licensing/fulfilment. Keep real payment files and live checkout disabled.

Run: python -m unittest discover -s tests -v

This file records the first historical recovery pass. Current implemented controls, tests and remaining blockers are tracked in PROJECT-STATE.md and security-model.md.
