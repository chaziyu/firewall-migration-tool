"""Shared frontend dependency manager and cross-process build coordinator.

Used by Desktop (`desktop-pipeline.cmd`), Local Web (`prepare_frontend.cmd`),
and Static Web (`browser-runtime/build.py`) so npm dependencies are installed
only when their fingerprint changes or required binaries are missing.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Iterator

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.build.desktop_build_state import (
    frontend_build_fingerprint,
    frontend_dependencies_fingerprint,
    frontend_dependencies_ready,
    frontend_output_ready,
)

DEFAULT_LOCK_PATH = ROOT / ".tools/frontend-build.lock"
DEFAULT_DEPS_STATE = ROOT / "src/frontend/node_modules/.frontend-dependencies.fingerprint"
LOCK_RETRY_DELAYS = (2.0, 5.0, 10.0)
TRANSIENT_LOCK_PATTERN = re.compile(
    r"\b(?:EPERM|EBUSY|ENOTEMPTY|ERR_FS_EISDIR)\b|resource busy or locked",
    re.IGNORECASE,
)


def default_target_paths(target: str, root: Path = ROOT) -> tuple[Path, Path]:
    if target == "desktop":
        return (
            root / "installer/build/frontend_dist",
            root / "installer/build/frontend.fingerprint",
        )
    if target == "web":
        return (
            root / "src/frontend/dist",
            root / "src/frontend/dist/.web-build.fingerprint",
        )
    if target == "browser":
        return (
            root / "browser-runtime/.frontend-dist",
            root / "browser-runtime/.frontend-dist/.browser-build.fingerprint",
        )
    raise ValueError(f"Unsupported frontend target: {target!r}")


def _write_stamp(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(value + "\n", encoding="ascii")
    tmp.replace(path)


def _read_stamp(path: Path) -> str | None:
    try:
        return path.read_text(encoding="ascii").strip()
    except OSError:
        return None


def is_transient_lock_error(output: str) -> bool:
    return bool(TRANSIENT_LOCK_PATTERN.search(output))


@contextmanager
def frontend_lock(lock_path: Path = DEFAULT_LOCK_PATH, *, timeout_seconds: float = 180.0) -> Iterator[None]:
    """Acquire an advisory cross-process lock covering npm install and build."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    handle = lock_path.open("a+b")
    deadline = time.monotonic() + max(0.0, timeout_seconds)
    acquired = False
    waited = False
    try:
        while True:
            try:
                if os.name == "nt":
                    import msvcrt

                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(
                        f"Timed out after {timeout_seconds:.0f}s waiting for frontend build lock: {lock_path}. "
                        "Another frontend build or dependency install appears to be in progress."
                    )
                if not waited:
                    print("[Frontend] Waiting for another frontend build to finish...", flush=True)
                    waited = True
                time.sleep(0.25)
        yield
    finally:
        if acquired:
            try:
                if os.name == "nt":
                    import msvcrt

                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
        handle.close()


def _npm_command() -> str:
    return "npm.cmd" if os.name == "nt" else "npm"


def ensure_dependencies(
    *,
    root: Path = ROOT,
    deps_state: Path | None = None,
    force_deps: bool = False,
    retry_delays: tuple[float, ...] = LOCK_RETRY_DELAYS,
) -> bool:
    """Install npm dependencies only when fingerprint differs or binaries are missing.

    Returns True when `npm ci` was executed, False when cached dependencies were reused.
    """
    frontend = root / "src/frontend"
    stamp_path = deps_state or (frontend / "node_modules/.frontend-dependencies.fingerprint")
    expected = frontend_dependencies_fingerprint(root)
    if not force_deps and _read_stamp(stamp_path) == expected and frontend_dependencies_ready(frontend):
        print("[Frontend] npm dependencies up to date; skipping npm ci.", flush=True)
        return False

    cmd = [_npm_command(), "ci", "--prefer-offline", "--no-audit", "--no-fund"]
    attempts = len(retry_delays) + 1
    for attempt in range(1, attempts + 1):
        print(f"[Frontend] Synchronizing npm dependencies (attempt {attempt}/{attempts})...", flush=True)
        proc = subprocess.run(
            cmd,
            cwd=frontend,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.stdout:
            print(proc.stdout, end="", flush=True)
        if proc.stderr:
            print(proc.stderr, end="", file=sys.stderr, flush=True)
        if proc.returncode == 0:
            if not frontend_dependencies_ready(frontend):
                raise RuntimeError(
                    "npm ci completed, but required binaries (tsc / vite) are still missing under "
                    f"{frontend / 'node_modules/.bin'}. Aborting without running build."
                )
            _write_stamp(stamp_path, expected)
            return True

        combined = f"{proc.stdout}\n{proc.stderr}"
        if is_transient_lock_error(combined) and attempt < attempts:
            delay = retry_delays[attempt - 1]
            print(
                f"[Frontend] Transient Windows file lock detected during npm ci; retrying in {delay:.1f}s...",
                file=sys.stderr,
                flush=True,
            )
            time.sleep(delay)
            continue

        if is_transient_lock_error(combined):
            raise RuntimeError(
                f"npm ci failed persistently due to a locked file under {frontend / 'node_modules'}. "
                "Close any dev server, editor watcher, terminal, or scanner holding files in "
                "src/frontend/node_modules (for example Rolldown native binaries), then retry. "
                "No unrelated Node.js processes were terminated."
            )
        raise RuntimeError(
            f"npm ci failed with exit code {proc.returncode}. Aborting before frontend compilation."
        )

    raise RuntimeError("npm ci failed unexpectedly.")


def build_frontend(
    *,
    target: str,
    root: Path = ROOT,
    out_dir: Path | None = None,
    state_path: Path | None = None,
    deps_state: Path | None = None,
    lock_path: Path | None = None,
    lock_timeout: float = 180.0,
    force_deps: bool = False,
    force_build: bool = False,
    deps_only: bool = False,
    build_id: str = "",
) -> Path:
    """Coordinate dependency synchronization and target-isolated frontend compilation."""
    default_out, default_state = default_target_paths(target, root)
    resolved_out = out_dir or default_out
    resolved_state = state_path or default_state
    resolved_lock = lock_path or (root / ".tools/frontend-build.lock")
    frontend = root / "src/frontend"

    with frontend_lock(resolved_lock, timeout_seconds=lock_timeout):
        if not deps_only and not force_build and not force_deps:
            expected_build = frontend_build_fingerprint(target, root=root, build_id=build_id)
            if _read_stamp(resolved_state) == expected_build and frontend_output_ready(resolved_out):
                print(f"[Frontend:{target}] Build up to date; skipping npm ci and compilation.", flush=True)
                return resolved_out

        # Never compile if dependency synchronization fails.
        ensure_dependencies(root=root, deps_state=deps_state, force_deps=force_deps)
        if deps_only:
            return resolved_out

        expected_build = frontend_build_fingerprint(target, root=root, build_id=build_id)
        if not force_build and _read_stamp(resolved_state) == expected_build and frontend_output_ready(resolved_out):
            print(f"[Frontend:{target}] Build output already matches current sources.", flush=True)
            return resolved_out

        resolved_out.parent.mkdir(parents=True, exist_ok=True)
        cmd = [_npm_command(), "run", "build", "--", "--outDir", str(resolved_out), "--emptyOutDir"]
        env = dict(os.environ)
        if target == "browser":
            cmd.extend(["--base=./"])
            env["VITE_BROWSER_RUNTIME"] = "1"
            if build_id:
                env["VITE_BROWSER_BUILD"] = build_id

        print(f"[Frontend:{target}] Building production bundle into {resolved_out}...", flush=True)
        proc = subprocess.run(cmd, cwd=frontend, env=env, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"Frontend build failed for target '{target}' with exit code {proc.returncode}.")
        if not frontend_output_ready(resolved_out):
            raise RuntimeError(f"Frontend build for target '{target}' did not produce expected output in {resolved_out}.")

        _write_stamp(resolved_state, expected_build)
        return resolved_out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=("desktop", "web", "browser"), required=True)
    parser.add_argument("--out-dir", type=Path, default=None)
    parser.add_argument("--state", type=Path, default=None)
    parser.add_argument("--deps-state", type=Path, default=None)
    parser.add_argument("--lock-path", type=Path, default=None)
    parser.add_argument("--lock-timeout", type=float, default=180.0)
    parser.add_argument("--force-deps", action="store_true")
    parser.add_argument("--force-build", action="store_true")
    parser.add_argument("--deps-only", action="store_true")
    parser.add_argument("--build-id", default="")
    args = parser.parse_args(argv)

    try:
        build_frontend(
            target=args.target,
            out_dir=args.out_dir,
            state_path=args.state,
            deps_state=args.deps_state,
            lock_path=args.lock_path,
            lock_timeout=args.lock_timeout,
            force_deps=args.force_deps,
            force_build=args.force_build,
            deps_only=args.deps_only,
            build_id=args.build_id,
        )
    except (OSError, RuntimeError, TimeoutError, ValueError, subprocess.SubprocessError) as exc:
        print(f"[Frontend] ERROR: {exc}", file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
