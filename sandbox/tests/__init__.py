"""Test suite for installit.mowalker.ai sandbox supervisor."""

from __future__ import annotations

from pathlib import Path
import sys

_SANDBOX_ROOT = str(Path(__file__).resolve().parent.parent)
if _SANDBOX_ROOT not in sys.path:
    sys.path.insert(0, _SANDBOX_ROOT)
