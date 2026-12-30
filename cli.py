"""Runs the scanner from a copy of the repository, without installing it."""
import sys

from ai_sast.cli import main

if __name__ == "__main__":
    sys.exit(main())
