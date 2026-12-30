"""Allows running the scanner with: python -m ai_sast"""
import sys

from ai_sast.cli import main

if __name__ == "__main__":
    sys.exit(main())
