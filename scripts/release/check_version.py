"""Verify release tag and installer filename against project metadata."""

from __future__ import annotations

import argparse
from pathlib import Path
import tomllib

ROOT = Path(__file__).resolve().parents[2]


def verify_release_version(tag: str, installer: Path) -> str:
    version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    expected_tag = f"v{version}"
    expected_name = f"FirewallMigrationTool-Setup-{version}.exe"
    if tag != expected_tag:
        raise ValueError(f"Release tag must be {expected_tag}, got {tag}")
    if installer.name != expected_name or not installer.is_file() or installer.stat().st_size == 0:
        raise ValueError(f"Expected non-empty installer {expected_name}, got {installer}")
    return version


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--installer", type=Path, required=True)
    args = parser.parse_args()
    print(f"Verified {args.tag} and {args.installer.name}")
    verify_release_version(args.tag, args.installer)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
