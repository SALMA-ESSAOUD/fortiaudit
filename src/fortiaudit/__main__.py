"""Permet `python -m fortiaudit ...`."""
import sys

from fortiaudit.cli import main

if __name__ == "__main__":
    sys.exit(main())
