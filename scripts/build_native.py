"""Build on the target OS/architecture. Never publishes or claims signing."""
import os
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
from batchseal import __version__
name = f'batchseal-{__version__}-{platform.system().lower()}-{platform.machine().lower()}-unsigned'
shutil.make_archive(str(root / 'dist' / name), 'zip', root / 'dist', 'batchseal')
print(root / 'dist' / (name + '.zip'))
