"""Allow running the package via ``python -m http_security_header_checker``."""

from __future__ import annotations

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
