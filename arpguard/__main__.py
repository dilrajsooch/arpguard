"""Enable ``python -m arpguard``."""

from __future__ import annotations

import sys

from arpguard.cli import main

if __name__ == "__main__":
    sys.exit(main())
