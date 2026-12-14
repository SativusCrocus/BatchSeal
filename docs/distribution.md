# Distribution and installation

Version: 0.5.0rc1, synthetic evaluation candidate. No production release is published.

## Packaging decision

Use a standard Python wheel plus PyInstaller one-directory bundles. The existing browser
interface and two runtime dependencies remain; no Electron or embedded web server framework
is introduced. One-directory bundles avoid executable self-extraction at every launch and
permit inspection of bundled libraries. Build each native bundle on its target OS and CPU.
The wheel is the portable alternative; CI also builds an Intel macOS native bundle.
[PyInstaller usage](https://pyinstaller.org/en/stable/usage.html) documents these build modes.

The macOS ARM64 bundle supports Apple Silicon, including M4, subject to the OS minimum of
its Python/runtime build. The local artifact was built on the host Mac; check its included
build metadata and test on each supported OS version before distribution. Windows 11 and Linux
bundles are built and smoke-tested by CI, not cross-compiled on macOS. Intel Macs can use
the Intel CI bundle or a native Intel Python and the wheel. CI Windows runners use Windows
Server; physical Windows 11 acceptance remains a separate release requirement.

## macOS M4 — source installation

Install a trusted ARM64 Python 3.12+ first (Python 3.10+ is supported by the source tests).

```sh
git clone --branch fix/production-hardening-20261209 https://github.com/SativusCrocus/BatchSeal.git
cd BatchSeal
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements/runtime.lock
.venv/bin/python -m pip install --no-deps .
mkdir -m 700 synthetic-workspace
.venv/bin/batchseal ui --workspace "$PWD/synthetic-workspace"
```

Open `http://127.0.0.1:8765`. Use synthetic data. Ctrl+C stops the server. The default
workspace enables evaluation workflows; `--licensed --vendor-key /trusted/vendor-public.txt`
enforces signed Practice entitlements for client provisioning/enrolment. Neither mode is
payment authorisation. The vendor public key is base64 Ed25519, distributed independently.

## Portable wheel / native bundle

Obtain artifacts and `SHA256SUMS.txt` from the same reviewed CI run. Use a clean
directory for each complete download. Verification checks every top-level file once,
rejects symbolic links and excludes unpacked subdirectories. Verify the manifest using
`python scripts/artifact_checksums.py /path/to/artifacts --verify`. Checksums detect corruption;
they do not authenticate a maliciously replaced manifest. Authenticate the commit/run separately.

Install a wheel into a private venv after installing the hashed runtime lock:
`python -m pip install --no-deps /path/to/batchseal_core-0.5.0rc1-py3-none-any.whl`.
For an unsigned native zip, extract it into a chosen application directory and run
`./batchseal/batchseal ui --workspace /absolute/private/workspace` (Windows: `batchseal.exe`).
Do not remove OS quarantine or disable Gatekeeper as part of this installation procedure.
If OS policy blocks unsigned software, use the reviewed Python installation or wait for signing.

## Builds and reproducibility

`python -m build --no-isolation` builds wheel/sdist; `python scripts/build_native.py` builds a
native zip. Install `requirements/tools.txt` for build tools. Runtime dependencies are pinned
with hashes; engineering tools are version-pinned, with transitive build-tool locking still a
reproducibility limitation. CI pins third-party actions by commit, records checksums, produces
a runtime CycloneDX SBOM, installs the wheel into a clean environment and checks UI resources.
The source archive includes runtime locks, engineering scripts and operating guides; CI also
installs that archive and checks its UI resources after uninstalling the wheel.
`SOURCE_DATE_EPOCH` and `PYTHONHASHSEED` reduce variation; native binaries are not claimed
bit-for-bit reproducible across hosts. Generated checksums are verified before upload.

macOS bundles receive PyInstaller's local ad-hoc signature where required by the loader.
That is **not** a Developer ID signature or Apple notarisation. Filenames remain `unsigned`.

## Signing preparation — release operator only

After review and separate release approval, build on a controlled runner. For macOS supply a
Developer ID Application identity through the runner's temporary keychain and add
`--codesign-identity` to the PyInstaller invocation. Validate hardened-runtime entitlements
for the chosen Python version; sign nested Mach-O files before the outer application. Submit
a zip using `xcrun notarytool submit ... --keychain-profile ... --wait`; inspect the result,
staple the ticket to the app, and run `codesign --verify --deep --strict` and `spctl --assess`.
No identity, keychain password, Apple ID, certificate or notarisation result is invented here.
Windows Authenticode requires an organisation-controlled signing certificate/HSM and
`signtool sign` / `signtool verify`; record timestamps and verification output. These commands
are preparation, not an enabled publishing job. There is no automatic release trigger.

## Uninstall / upgrade

Stop the server. Remove the chosen application folder or venv to uninstall code. Client vaults
are separate and remain. Follow retention/deletion procedures before deleting workspace data.
Before upgrading, take an encrypted backup and independently protected current checkpoint,
verify the candidate artifact, install into a new environment and test recovery with synthetic
data. Do not overwrite an active workspace or downgrade its registry/checkpoint.

## Prepared manual signing workflow

`signing-candidate.yml` is manual-only and requires a dedicated operator-controlled Mac runner
labelled `batchseal-signing`, with a provisioned Developer ID identity and notarytool keychain
profile. No such runner or credentials are provisioned by this change. Configure required
reviewers on `release-signing` and restrict who can dispatch before enabling it. The operator
supplies an exact reviewed 40-character commit and checks its required CI manually. The workflow
builds/tests that commit, signs nested Mach-O files, notarises a new DMG, staples/validates it,
and uploads a short-lived candidate artifact. It never creates a GitHub release or deploys.

`scripts/sign_macos_candidate.py ... --output ...` defaults to a dry run; `--execute` requires
`BATCHSEAL_SIGNING_IDENTITY` and `BATCHSEAL_NOTARY_PROFILE`. The script has been exercised only
in dry-run mode here. Actual hardened-runtime, signing/notarisation and clean-machine Gatekeeper
acceptance remain blocked on legitimate credentials and independent release approval.
