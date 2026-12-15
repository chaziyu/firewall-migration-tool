"""Fingerprint frontend build inputs for safe desktop fast builds."""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
from pathlib import Path
import subprocess
import sys
import sysconfig

ROOT = Path(__file__).resolve().parents[2]
FRONTEND = ROOT / "src/frontend"


def frontend_fingerprint() -> str:
    digest = hashlib.sha256()
    digest.update(sys.version.encode("utf-8"))
    digest.update(b"\0")
    node = subprocess.run(["node", "--version"], cwd=ROOT, capture_output=True, text=True, check=True)
    digest.update(node.stdout.strip().encode("ascii"))
    digest.update(b"\0")
    npm_cmd = "npm.cmd" if sys.platform == "win32" else "npm"
    npm = subprocess.run([npm_cmd, "--version"], cwd=ROOT, capture_output=True, text=True, check=False)
    digest.update(npm.stdout.strip().encode("ascii") if npm.returncode == 0 else b"npm-unknown")
    digest.update(b"\0")
    for path in sorted(FRONTEND.rglob("*")):
        if not path.is_file() or any(part in {"node_modules", "dist"} for part in path.relative_to(FRONTEND).parts):
            continue
        relative = path.relative_to(FRONTEND).as_posix()
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def dependency_fingerprint() -> str:
    digest = hashlib.sha256()
    for path in (
        ROOT / "pyproject.toml",
        ROOT / "scripts/build/desktop-requirements.txt",
        ROOT / "scripts/build/desktop_build_state.py",
    ):
        digest.update(path.read_bytes())
        digest.update(b"\0")
    for abi_value in (
        sys.version,
        sys.implementation.cache_tag or "",
        sysconfig.get_platform(),
        str(sysconfig.get_config_var("EXT_SUFFIX") or ""),
    ):
        digest.update(abi_value.encode("utf-8"))
        digest.update(b"\0")
    for package in (
        "firewall-migration-tool",
        "nuitka",
        "pyinstaller",
        "ordered-set",
        "zstandard",
        "flask",
        "waitress",
        "openpyxl",
        "cryptography",
    ):
        digest.update(package.encode("ascii"))
        digest.update(b"=")
        try:
            digest.update(importlib.metadata.version(package).encode("ascii"))
        except importlib.metadata.PackageNotFoundError:
            digest.update(b"missing")
        digest.update(b"\0")
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "write", "dependencies-check", "dependencies-write"))
    parser.add_argument("--state", type=Path, required=True)
    args = parser.parse_args()
    dependency_action = args.action.startswith("dependencies-")
    expected = dependency_fingerprint() if dependency_action else frontend_fingerprint()
    check_action = args.action.endswith("check")
    if check_action:
        try:
            actual = args.state.read_text(encoding="ascii").strip()
        except OSError:
            return 1
        output_ready = dependency_action or (FRONTEND / "dist/index.html").is_file()
        return 0 if actual == expected and output_ready else 1
    args.state.parent.mkdir(parents=True, exist_ok=True)
    args.state.write_text(expected + "\n", encoding="ascii")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
