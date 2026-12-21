import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

# Keep output free of colors.
os.environ.setdefault("NO_COLOR", "1")


import pytest


@pytest.fixture(autouse=True)
def _no_proxy_bypass(monkeypatch):
    """urllib skips explicit proxies for hosts in NO_PROXY; the tests talk to 127.0.0.1."""
    for var in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(var, raising=False)
