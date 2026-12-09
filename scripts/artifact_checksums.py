"""Create or verify a flat artifact manifest; paths cannot escape the directory."""
import argparse
import hashlib
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    root = args.directory.resolve()
    manifest = root / 'SHA256SUMS.txt'
    if args.verify:
        lines = manifest.read_text().splitlines()
        if not lines:
            raise ValueError('EMPTY_ARTIFACT_MANIFEST')
        for line in lines:
            expected, name = line.split('  ', 1)
            if Path(name).name != name or (root / name).is_symlink():
                raise ValueError('UNSAFE_ARTIFACT_PATH')
            if hashlib.sha256((root / name).read_bytes()).hexdigest() != expected:
                raise ValueError('ARTIFACT_DIGEST_MISMATCH')
        print(f'Verified {len(lines)} artifact checksums')
    else:
        files = sorted(p for p in root.iterdir() if p.is_file() and p.name != manifest.name)
        manifest.write_text(''.join(f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n' for p in files))


if __name__ == '__main__':
    main()
