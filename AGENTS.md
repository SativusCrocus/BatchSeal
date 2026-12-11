# BatchSeal engineering continuity

Preserve the Python engine, parser profiles, CLI and public inspector. No bank credentials,
fund custody, AI services, telemetry or remote payment-file processing. Use synthetic data.
The desktop is a single local OS operator workspace, not multi-user tenancy.

- `python -m venv .venv && .venv/bin/python -m pip install -e .`
- `.venv/bin/python -m unittest discover -s tests -v`
- `.venv/bin/python -m batchseal.cli ui --workspace /absolute/private/workspace`
- Read `docs/PROJECT-STATE.md` before changes. Update it at each milestone.
- Default payment decisions fail closed without independently reviewed current checkpoints.
  Never auto-pin a supplied registry. Synthetic mode must be explicit and signed into evidence.
- Commercial entitlements cannot change findings or payment decisions. Live checkout stays off.
- Maker, Approver and Recovery keys are distinct. Bind keys to the client and current registry.
- Client operations use server-derived paths, context tokens and expected registry heads.
- Preserve existing tests and assertions. Use bounded input, private atomic writes and stale-writer checks.
- Do not log secrets, full bank details or raw payment files. Do not store payment files in history.
- No production release, live billing, real payments, force push or merge without explicit approval.
- PR #1 is merged into main with user approval. Resume from current main and read PROJECT-STATE.
- Vercel serves only `web_inspector/`; never deploy local vaults, keystores or the Practice engine.
- Keep README and architecture artwork aligned with implementation; use requirements/docs.txt only for documentation tooling.
