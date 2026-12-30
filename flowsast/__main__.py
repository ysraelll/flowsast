"""Allows running the scanner with: python -m flowsast"""
import sys

from flowsast.cli import main

if __name__ == "__main__":
    sys.exit(main())
