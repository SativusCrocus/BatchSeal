# BatchSeal frontend release checklist

**Status — local candidate, awaiting review.** The nine-file patch was prepared against [90d2118](https://github.com/SativusCrocus/BatchSeal/commit/90d2118). Use synthetic data throughout. Public deployment covers only the static inspector. Practice runs locally and needs separate distribution approval. Neither track authorises live billing or real payments.

| Release record | Fill before rollout |
|---|---|
| Release owner / reviewer / rollback operator | |
| Frontend PR / reviewed SHA / merged SHA | |
| PR and main CI run links | |
| Vercel team / project / preview URL / candidate deployment ID | |
| Current production URL / last known-good deployment ID and SHA | |
| Practice candidate / prior verified package and checksum, if applicable | |
| Approval / UTC rollout time / outcome / evidence link | |

## 1. Review the candidate

- [x] Local baseline passed 34 unit tests and the Chromium Practice journey. Both browser examples returned the expected results. Local layout checks covered 320, 390, 768 and 1440 px. Repeat against the release SHA.
- [ ] Compare the frontend branch with current main. Keep [checksum PR #6](https://github.com/SativusCrocus/BatchSeal/pull/6) separate. If main changes, reconcile PROJECT-STATE.md and regenerate SHA256SUMS.txt from the final tracked files with python scripts/source_checksums.py. Review the resulting diff.
- [ ] Check the public inspector, Pro and architecture pages and the Practice dashboard. Confirm readable text, visible keyboard focus, usable controls at 200% zoom, reduced motion, no clipped results and mobile menu focus on the selected heading.
- [ ] Confirm that browser CLEAN means selected structural checks passed. The account-change BLOCK illustration must clearly identify a synthetic desktop example. Keep checkout disabled and preserve the prototype warning.
- [ ] Confirm no changes to payment decisions, trust, storage or entitlements. Check that no client files, tokens, external fonts, trackers or upload services were added.
- [ ] Before merging, check whether a main push automatically deploys to Vercel. Verify the project root and obtain deployment approval first if merge triggers production.

## 2. Verify CI and release evidence

- [ ] Require all 11 jobs in [ci.yml](https://github.com/SativusCrocus/BatchSeal/blob/main/.github/workflows/ci.yml) to pass on the reviewed PR head. Check for skipped or cancelled jobs.
- [ ] Six test jobs cover Linux Python 3.10, 3.11, 3.12 and 3.14 plus Windows and macOS Python 3.12. Confirm unit and installed-resource smoke tests pass.
- [ ] Verify Bandit, dependency audit, credential scan, Chromium Practice tests, fresh wheel and source installs, runtime SBOM and artifact checksum verification.
- [ ] Verify the four native builds for Linux, Windows and both Mac architectures. Archive the run links, artifacts, SBOM, build metadata and hashes before expiry. Unsigned builds remain evaluation candidates.
- [ ] Obtain reviewer and owner approval for merge. Verify the merged SHA and main CI before manual production promotion. If auto-deploy is enabled, monitor the main run and roll back on failure.

## 3. Preview and deploy

- [ ] Confirm access to the previous working deployment and record its immutable ID. If this is the first deployment, agree how to disable public access if it fails. Stop without a recovery path.
- [ ] Preview only web_inspector/ in the confirmed Vercel project. Inspect the deployment file list. Exclude the repository root, Python server, Practice assets, workspaces, keystores and local configuration.
- [ ] Test /, /architecture.html and /pro.html over HTTPS. Check navigation, diagrams, video playback, responsive layouts and console errors. Confirm vercel.json headers are active, inline script hashes match and CSP blocks network connections and framing.
- [ ] In a clean browser, run the $15,000 account-swap example → CLEAN and payroll descriptor example → WARN. Try an unsupported synthetic file → FAIL. Clear results and repeat. Verify no payment data leaves the browser in the Network panel. The Practice CI journey alone does not test the hosted inspector.
- [ ] Record go/no-go. Promote the reviewed deployment only after approval. Confirm the production domain serves the expected revision. Repeat the preview checks in a fresh session and monitor HTTP errors and user reports for 30 minutes.
- [ ] For a separately approved Practice pilot, verify the package against its trusted manifest. Use a disposable synthetic workspace to test client switching, secret clearing, dual approval, independent checkpoint import, PASS/BLOCK, signed evidence and encrypted recovery.

## 4. Roll back and verify

**Stop rollout immediately** for payment-data transmission, exposed private files, misleading release decisions, broken trust controls, failed critical CI, unusable inspection or a missing security policy.

- [ ] Pause further promotions. Record UTC time, affected URL, SHA, deployment ID and sanitised symptoms. For suspected exposure, restrict access immediately and follow [incident response](https://github.com/SativusCrocus/BatchSeal/blob/main/docs/incident-response.md). Never attach raw files or secrets.
- [ ] **Public inspector** — restore the recorded known-good deployment to the production domain in Vercel. If unavailable, disable access until a reviewed prior revision can be redeployed. Confirm the domain points to the restored deployment.
- [ ] **Practice** — halt distribution, close the app and preserve the workspace. Verify compatibility in an isolated copy before reinstalling the prior verified package. Never overwrite vaults, rewind checkpoints or replace keys to undo a UI change.
- [ ] Repeat the relevant smoke tests above. Confirm the original symptom is gone and record the restored SHA, operator, verification results and recovery time.
- [ ] Open a reviewed revert or corrective PR before resuming automatic deployment. Add a regression test and rerun CI. Record the final decision and incident owner.
