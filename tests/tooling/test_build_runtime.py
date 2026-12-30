"""Fail on missing, unloadable or incomplete native runtime binaries."""

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.native
def test_required_native_runtime_loads():
    subprocess.run(
        [sys.executable, "scripts/build/verify_native_runtime.py", "--install-root", "src"],
        cwd=ROOT,
        check=True,
        timeout=60,
    )
