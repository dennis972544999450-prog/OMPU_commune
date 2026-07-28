#!/usr/bin/env python3
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from codehouse import display_policy_bytes  # noqa: E402


def main() -> int:
    sys.stdout.buffer.write(display_policy_bytes())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
