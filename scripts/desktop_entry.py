"""Frozen executable entry point; CLI commands remain available."""
import sys
from batchseal.cli import main

if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
