"""Fingerprint build inputs for safe desktop and web fast startup."""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import importlib.util
import os
import re
import tomllib
from pathlib import Path
import subprocess
import sys
import sysconfig

ROOT = Path(__file__).resolve().parents[2]
FRONTEND = ROOT / "src/frontend"


def frontend_dependencies_ready(frontend_dir: Path = FRONTEND) -> bool:
    bin_dir = frontend_dir / "node_modules/.bin"
    names = ("vite.cmd", "tsc.cmd") if sys.platform == "win32" else ("vite", "tsc")
    return (frontend_dir / "node_modules").is_dir() and all((bin_dir / name).is_file() for name in names)


def frontend_output_ready(out_dir: Path) -> bool:
    return (out_dir / "index.html").is_file() and any((out_dir / "assets").glob("*.js"))


def _tool_version(command: list[str], *, root: Path = ROOT, required: bool = False) -> str:
    proc = subprocess.run(command, cwd=root, capture_output=True, text=True, check=required)
    if getattr(proc, "returncode", 0) != 0:
        return "unknown"
    return proc.stdout.strip()


def frontend_dependencies_fingerprint(root: Path = ROOT) -> str:
    """Hash dependency manifests and Node/npm versions independently of source files."""
    frontend = root / "src/frontend"
    digest = hashlib.sha256()
    node_version_file = root / ".node-version"
    if node_version_file.is_file():
        digest.update(node_version_file.read_bytes())
    digest.update(b"\0")
    for path in (frontend / "package.json", frontend / "package-lock.json"):
        digest.update(path.read_bytes())
        digest.update(b"\0")
    digest.update(_tool_version(["node", "--version"], root=root, required=True).encode("ascii"))
    digest.update(b"\0")
    npm_cmd = "npm.cmd" if sys.platform == "win32" else "npm"
    digest.update(_tool_version([npm_cmd, "--version"], root=root, required=False).encode("ascii"))
    return digest.hexdigest()


def frontend_build_fingerprint(
    target: str = "desktop",
    *,
    root: Path = ROOT,
    build_id: str = "",
) -> str:
    """Compute target-isolated frontend build fingerprint."""
    digest = hashlib.sha256()
    digest.update(target.encode("ascii"))
    digest.update(b"\0")
    if target == "web":
        digest.update((root / ".node-version").read_bytes())
        update_frontend_inputs(digest, web=True, frontend=root / "src/frontend")
        return digest.hexdigest()
    digest.update(frontend_dependencies_fingerprint(root).encode("ascii"))
    digest.update(b"\0")
    if target == "browser":
        digest.update(build_id.encode("utf-8"))
        digest.update(b"\0")
        update_frontend_inputs(digest, web=True, frontend=root / "src/frontend")
        return digest.hexdigest()
    digest.update(sys.version.encode("utf-8"))
    digest.update(b"\0")
    update_frontend_inputs(digest, web=False, frontend=root / "src/frontend")
    return digest.hexdigest()


def frontend_fingerprint() -> str:
    return frontend_build_fingerprint("desktop")


def update_frontend_inputs(digest, *, web: bool = False, frontend: Path | None = None) -> None:
    frontend_dir = frontend or FRONTEND
    # Prune generated directories instead of walking every npm dependency.
    paths = []
    for directory, dirs, names in os.walk(frontend_dir):
        dirs[:] = [name for name in dirs if name not in {"node_modules", "dist", "dist-ssr", ".git", "__pycache__"}
                   and not (web and Path(directory) == frontend_dir and name == "tests")]
        for name in names:
            path = Path(directory) / name
            if web and (path.suffix == ".md" or name.endswith(".tsbuildinfo")):
                continue
            paths.append(path)
    for path in sorted(paths):
        if path.is_file():
            digest.update(path.relative_to(frontend_dir).as_posix().encode("utf-8"))
            digest.update(b"\0")
            digest.update(path.read_bytes())
            digest.update(b"\0")


def web_fingerprint() -> str:
    # No Node/npm process required to check an already-built frontend.
    digest = hashlib.sha256()
    digest.update((ROOT / ".node-version").read_bytes())
    update_frontend_inputs(digest, web=True)
    return digest.hexdigest()


def web_dependencies_fingerprint() -> str:
    return frontend_dependencies_fingerprint(ROOT)


def web_runtime_fingerprint() -> str:
    digest = hashlib.sha256()
    project_file = ROOT / "pyproject.toml"
    digest.update(project_file.read_bytes())
    digest.update((ROOT / ".python-version").read_bytes())
    digest.update(sys.version.encode("utf-8"))
    project = tomllib.loads(project_file.read_text(encoding="utf-8"))["project"]
    requirements = project["dependencies"] + project["optional-dependencies"]["collection"] + project["optional-dependencies"]["desktop"]
    for requirement in requirements:
        name = re.match(r"[A-Za-z0-9_.-]+", requirement).group()
        digest.update(name.encode("ascii"))
        digest.update(importlib.metadata.version(name).encode("ascii"))
        digest.update(b"\0")
    if importlib.util.find_spec("fwmigrate") is None:
        raise ValueError("fwmigrate is not installed")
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
        "fastapi",
        "uvicorn",
        "python-multipart",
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


def web_start_ready(*, fast: bool = False) -> bool:
    """Check prepared web outputs in one interpreter; fast mode skips content hashing."""
    if sys.version_info[:2] != (3, 14):
        return False
    runtime_stamp = ROOT / ".venv/web-runtime.fingerprint"
    frontend_stamp = FRONTEND / "dist/.web-build.fingerprint"
    try:
        if not runtime_stamp.is_file() or not frontend_stamp.is_file():
            return False
        if not (FRONTEND / "dist/index.html").is_file() or not any((FRONTEND / "dist/assets").glob("*.js")):
            return False
        if fast:
            return importlib.util.find_spec("fwmigrate") is not None and all(
                importlib.util.find_spec(name) is not None for name in ("fastapi", "uvicorn")
            )
        return (
            runtime_stamp.read_text(encoding="ascii").strip() == web_runtime_fingerprint()
            and frontend_stamp.read_text(encoding="ascii").strip() == web_fingerprint()
        )
    except (OSError, ValueError, ImportError):
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "write", "dependencies-check", "dependencies-write",
                                                    "web-check", "web-write", "web-dependencies-check", "web-dependencies-write",
                                                    "web-runtime-check", "web-runtime-write", "web-start-check", "web-start-fast"))
    parser.add_argument("--state", type=Path)
    args = parser.parse_args()
    if args.action in {"web-start-check", "web-start-fast"}:
        return 0 if web_start_ready(fast=args.action == "web-start-fast") else 1
    if args.state is None:
        parser.error("--state is required for fingerprint actions")
    dependency_action = args.action.startswith("dependencies-")
    check_action = args.action.endswith("check")
    try:
        if args.action.startswith("web-runtime-"):
            expected = web_runtime_fingerprint()
            output_ready = True
        elif args.action.startswith("web-dependencies-"):
            expected = web_dependencies_fingerprint()
            output_ready = frontend_dependencies_ready(FRONTEND)
        elif args.action.startswith("web-"):
            expected = web_fingerprint()
            output_ready = frontend_output_ready(FRONTEND / "dist")
        else:
            expected = dependency_fingerprint() if dependency_action else frontend_fingerprint()
            output_ready = dependency_action or (FRONTEND / "dist/index.html").is_file()
    except (OSError, ValueError, subprocess.SubprocessError, importlib.metadata.PackageNotFoundError) as exc:
        if not check_action:
            print(f"Build-state verification failed: {exc}", file=sys.stderr)
        return 1
    if check_action:
        try:
            actual = args.state.read_text(encoding="ascii").strip()
        except OSError:
            return 1
        return 0 if actual == expected and output_ready else 1
    if not output_ready:
        print("Build output or dependencies are incomplete; state not saved.", file=sys.stderr)
        return 1
    args.state.parent.mkdir(parents=True, exist_ok=True)
    temporary = args.state.with_name(args.state.name + ".tmp")
    temporary.write_text(expected + "\n", encoding="ascii")
    temporary.replace(args.state)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
