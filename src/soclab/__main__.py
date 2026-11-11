"""Entry point for `python -m soclab`."""

import sys

from soclab.cli import main

if __name__ == "__main__":  # pragma: no cover - exercised through a subprocess test
    sys.exit(main())
