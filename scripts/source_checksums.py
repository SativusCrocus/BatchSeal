"""Source checksums for tracked files; not a signature or release trust anchor."""
import hashlib
from pathlib import Path
import subprocess

files = subprocess.check_output(['git', 'ls-files', '-z']).decode().split('\0')
Path('SHA256SUMS.txt').write_text(''.join(f'{hashlib.sha256(Path(n).read_bytes()).hexdigest()}  {n}\n' for n in sorted(files) if n and n != 'SHA256SUMS.txt'))
