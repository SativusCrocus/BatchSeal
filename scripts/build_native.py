"""Build on the target OS/architecture. Never publishes or claims signing."""
import os
import json
import importlib.metadata
import sysconfig
from pathlib import Path
import platform
import shutil
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
os.chdir(root)
os.environ.setdefault('PYINSTALLER_CONFIG_DIR', str(root / 'build' / 'pyinstaller-cache'))
subprocess.run([sys.executable, '-m', 'PyInstaller', '--noconfirm', '--clean', '--onedir',
    '--name', 'batchseal', '--specpath', 'build', '--paths', '.', '--collect-data', 'batchseal.desktop',
    'scripts/desktop_entry.py'], check=True)
exe = root / 'dist' / 'batchseal' / ('batchseal.exe' if os.name == 'nt' else 'batchseal')
subprocess.run([str(exe), '--version'], check=True)
subprocess.run([sys.executable, 'scripts/smoke_native.py', str(exe)], check=True)
metadata = {"schema": "batchseal.build.v1", "platform": platform.platform(), "machine": platform.machine(),
            "python": platform.python_version(), "source_commit": subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
            "signing": "NO_DEVELOPER_ID_OR_NOTARISATION", "source_date_epoch": os.environ.get('SOURCE_DATE_EPOCH')}
(exe.parent / 'BUILD-INFO.json').write_text(json.dumps(metadata, indent=2) + '\n')
# Preserve project and dependency licence notices in each redistributable bundle.
shutil.copy2(root / 'LICENSE', exe.parent / 'LICENSE')
shutil.copy2(root / 'docs' / 'distribution.md', exe.parent / 'INSTALL.md')
for name in ('cryptography', 'cffi', 'pycparser', 'defusedxml', 'typing-extensions'):
    try:
        distribution = importlib.metadata.distribution(name)
    except importlib.metadata.PackageNotFoundError:
        continue
    for item in distribution.files or ():
        if any(word in str(item).lower() for word in ('license', 'copying', 'notice')):
            source = Path(distribution.locate_file(item))
            if source.is_file():
                target = exe.parent / 'licenses' / name / str(item).replace('/', '_').replace('\\', '_')
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, target)
python_licenses = [Path(sysconfig.get_path('stdlib')) / 'LICENSE.txt', Path(sys.base_prefix) / 'LICENSE.txt']
for source in python_licenses:
    if source.is_file():
        target = exe.parent / 'licenses' / 'Python-LICENSE.txt'
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        break
from batchseal import __version__
name = f'batchseal-{__version__}-{platform.system().lower()}-{platform.machine().lower()}-unsigned'
shutil.make_archive(str(root / 'dist' / name), 'zip', root / 'dist', 'batchseal')
print(root / 'dist' / (name + '.zip'))
