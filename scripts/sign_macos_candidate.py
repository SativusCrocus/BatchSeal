"""Explicit operator-only Developer ID + notarisation preparation. Never publishes."""
import argparse
import os
import json
from pathlib import Path
import platform
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bundle', type=Path, help='Reviewed PyInstaller one-directory bundle')
    parser.add_argument('--output', type=Path, required=True, help='New DMG path; must not exist')
    parser.add_argument('--execute', action='store_true', help='Sign and notarise using operator-provisioned credentials')
    args = parser.parse_args()
    root = args.bundle.resolve(strict=True)
    if not root.is_dir() or args.output.exists() or args.output.is_symlink():
        raise ValueError('REVIEWED_DIRECTORY_AND_NEW_OUTPUT_REQUIRED')
    files = []
    for path in root.rglob('*'):
        if path.is_symlink():
            if not path.resolve().is_relative_to(root):
                raise ValueError('BUNDLE_SYMLINK_ESCAPES')
            continue
        if path.is_file():
            with path.open('rb') as stream:
                if stream.read(4) in (b'\xcf\xfa\xed\xfe', b'\xce\xfa\xed\xfe', b'\xfe\xed\xfa\xcf', b'\xca\xfe\xba\xbe'):
                    files.append(path)
    if not files:
        raise ValueError('NO_MACHO_BINARIES')
    print(f'Candidate: {len(files)} Mach-O files; output {args.output.name}; no publishing step.')
    if not args.execute:
        print('Dry run only. Supply BATCHSEAL_SIGNING_IDENTITY and BATCHSEAL_NOTARY_PROFILE to execute.')
        return
    if platform.system() != 'Darwin':
        raise ValueError('MACOS_REQUIRED')
    identity = os.environ['BATCHSEAL_SIGNING_IDENTITY']
    profile = os.environ['BATCHSEAL_NOTARY_PROFILE']
    for path in sorted(files, key=lambda p: len(p.parts), reverse=True):
        subprocess.run(['codesign', '--force', '--options', 'runtime', '--timestamp', '--sign', identity, str(path)], check=True)
        subprocess.run(['codesign', '--verify', '--strict', str(path)], check=True)
    subprocess.run(['hdiutil', 'create', '-volname', 'BatchSeal', '-srcfolder', str(root), '-format', 'UDZO', str(args.output)], check=True)
    subprocess.run(['codesign', '--timestamp', '--sign', identity, str(args.output)], check=True)
    result = subprocess.run(['xcrun', 'notarytool', 'submit', str(args.output), '--keychain-profile', profile, '--wait', '--output-format', 'json'], check=True, capture_output=True, text=True)
    if json.loads(result.stdout).get('status') != 'Accepted':
        raise ValueError('NOTARISATION_NOT_ACCEPTED')
    subprocess.run(['xcrun', 'stapler', 'staple', str(args.output)], check=True)
    subprocess.run(['xcrun', 'stapler', 'validate', str(args.output)], check=True)
    subprocess.run(['spctl', '--assess', '--type', 'open', '--context', 'context:primary-signature', str(args.output)], check=True)
    print('Signed candidate verified. Separate approval is required before publication.')


if __name__ == '__main__':
    main()
