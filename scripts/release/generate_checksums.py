"""Write a deterministic SHA256SUMS.txt for the final installer artifacts."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path


def generate_checksums(installer_dir: Path, pattern: str, manifest_name: str) -> Path:
    files = sorted(path for path in installer_dir.glob(pattern) if path.is_file())
    if not files:
        raise FileNotFoundError(f"No installers matched {pattern!r} in {installer_dir}")
    lines = [f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}" for path in files]
    destination = installer_dir / manifest_name
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    temporary.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    temporary.replace(destination)
    return destination


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installer-dir", type=Path, required=True)
    parser.add_argument("--pattern", default="FirewallMigrationTool-Setup-*.exe")
    parser.add_argument("--manifest", default="SHA256SUMS.txt")
    args = parser.parse_args()
    path = generate_checksums(args.installer_dir, args.pattern, args.manifest)
    print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
