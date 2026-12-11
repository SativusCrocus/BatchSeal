"""Conservative credential-pattern scanner for tracked text; never prints matched secrets."""
import re
import subprocess
from pathlib import Path

patterns = [re.compile(p) for p in (
    rb'-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----',
    rb'AKIA[0-9A-Z]{16}', rb'gh[pousr]_[A-Za-z0-9]{30,}',
    rb'github_pat_[A-Za-z0-9_]{60,}', rb'sk_live_[A-Za-z0-9]{20,}',
)]
files = subprocess.check_output(['git', 'ls-files', '-z']).split(b'\0')
errors = []
for raw in files:
    if not raw:
        continue
    path = Path(raw.decode())
    if path.suffix in {'.mp4', '.jpg', '.png'}:
        continue
    content = path.read_bytes()
    if any(pattern.search(content) for pattern in patterns):
        errors.append(str(path))
if errors:
    raise SystemExit('Potential credential patterns in: ' + ', '.join(errors))
print('Tracked-file credential-pattern scan passed (not a guarantee of absence).')
