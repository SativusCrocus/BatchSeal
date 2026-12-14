"""Create or verify a flat artifact manifest. Never open paths from the manifest."""
import argparse
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory


def digest(path):
    result = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            result.update(chunk)
    return result.hexdigest()


def check_artifacts(root, verify):
    manifest = root / 'SHA256SUMS.txt'
    files = {}
    for path in sorted(root.iterdir()):
        if path.is_symlink():
            raise ValueError('UNSAFE_ARTIFACT_PATH')
        if path.is_dir() and path != manifest:
            continue  # Native builds leave the unpacked application beside the ZIP.
        if not path.is_file() or not path.name.isprintable() or '\\' in path.name:
            raise ValueError('UNSAFE_ARTIFACT_PATH')
        if path != manifest:
            files[path.name] = path
    if not files:
        raise ValueError('EMPTY_ARTIFACT_SET')

    if verify:
        expected = {}
        with manifest.open(encoding='utf-8') as stream:
            for line in stream:
                checksum, _, name = line.rstrip('\n').partition('  ')
                if name not in files or name in expected:
                    raise ValueError('INVALID_ARTIFACT_ENTRY')
                expected[name] = checksum
        if expected.keys() != files.keys():
            raise ValueError('INCOMPLETE_ARTIFACT_MANIFEST')
        for name, path in files.items():
            if digest(path) != expected[name]:
                raise ValueError('ARTIFACT_DIGEST_MISMATCH')
        print(f'Verified {len(files)} artifact checksums')
    else:
        with TemporaryDirectory(dir=root) as staging:
            temp = Path(staging) / manifest.name
            with temp.open('w', encoding='utf-8') as stream:
                for name, path in files.items():
                    stream.write(f'{digest(path)}  {name}\n')
            temp.replace(manifest)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    check_artifacts(args.directory.resolve(), args.verify)


if __name__ == '__main__':
    main()
