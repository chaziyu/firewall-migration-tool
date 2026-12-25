"""Synchronize startup UI defaults with the shared backend intake limits."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import runpy

ROOT = Path(__file__).resolve().parents[2]
TARGET = ROOT / "src/frontend/src/platform/runtimeDefaults.json"


def expected_content():
    defaults = runpy.run_path(str(ROOT / "src/fwmigrate/collection/source_limits.py"))["offline_intake_defaults"]()
    return json.dumps(defaults, indent=2) + "\n"


def check():
    if TARGET.read_text(encoding="utf-8") != expected_content():
        raise ValueError("Runtime defaults out of sync; run python -m scripts.build.generate_runtime_defaults")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    if parser.parse_args().check:
        check()
    else:
        TARGET.write_text(expected_content(), encoding="utf-8")


if __name__ == "__main__":
    main()
