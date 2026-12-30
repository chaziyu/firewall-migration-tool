"""Prepare trusted, source-matched WASM wheels for the local static launcher."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote
import uuid
import zipfile

from scripts.build.build_native_exts import ROOT, _local_dependencies, native_extension_sources
from scripts.build.build_wasm_exts import (
    DEFAULT_OUT, GROUPS, PYODIDE_BUILD_VERSION, PYODIDE_VERSION, WASM_ABI,
    validate_wheel, verify_split, wheel_group,
)

REPOSITORY = "chaziyu/firewall-migration-tool"
MANIFEST = "wasm-build.json"
MANAGED = DEFAULT_OUT / "managed"
TRUSTED_WORKFLOWS = {".github/workflows/build-static-web.yml", ".github/workflows/cloudflare.yml"}
REMOTE_TIMEOUT = 1800


def source_fingerprints() -> dict[str, str]:
    common = [
        ROOT / ".python-version",
        ROOT / "scripts/build/build_wasm_exts.py",
        ROOT / "scripts/build/build_native_exts.py",
    ]
    result = {}
    for group, names in GROUPS.items():
        group_sources = tuple(
            path
            for name, paths in native_extension_sources()
            if name.rsplit(".", 1)[-1] in names
            for path in paths
        )
        files = common + list(_local_dependencies(group_sources))
        digest = hashlib.sha256()
        digest.update(f"{PYODIDE_VERSION}:{WASM_ABI}:{PYODIDE_BUILD_VERSION}:{group}".encode())
        for path in sorted(set(files), key=lambda item: item.relative_to(ROOT).as_posix()):
            digest.update(path.relative_to(ROOT).as_posix().encode() + b"\0")
            # Git autocrlf must not invalidate equivalent Windows and Linux checkouts.
            digest.update(path.read_bytes().replace(b"\r\n", b"\n") + b"\0")
        result[group] = digest.hexdigest()
    return result


def artifact_name(fingerprints: dict[str, str]) -> str:
    value = json.dumps(fingerprints, sort_keys=True, separators=(",", ":"))
    return "fmt-wasm-wheels-" + hashlib.sha256(value.encode()).hexdigest()


def wheel_sha(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_coverage(path: Path) -> None:
    wheels = sorted(path.glob("*.whl")) if path.is_dir() else [path]
    modules: set[str] = set()
    groups: set[str] = set()
    for wheel in wheels:
        group = wheel_group(wheel)
        found = set(validate_wheel(wheel))
        if group in groups or modules & found:
            raise ValueError("Duplicate WASM wheel group or extension")
        groups.add(group)
        modules.update(found)
    expected = {name for name, _ in native_extension_sources()}
    if modules != expected:
        raise ValueError("Incomplete WASM wheel coverage: " + ", ".join(sorted(expected - modules)))


def write_manifest(path: Path, fingerprints: dict[str, str]) -> None:
    verify_split(path)
    verify_coverage(path)
    records = {}
    for wheel in sorted(path.glob("*.whl")):
        group = wheel_group(wheel)
        records[group] = {
            "source": fingerprints[group], "filename": wheel.name, "sha256": wheel_sha(wheel),
        }
    target = path / MANIFEST
    target.write_text(json.dumps(records, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def valid_groups(path: Path, fingerprints: dict[str, str]) -> dict[str, Path]:
    try:
        records = json.loads((path / MANIFEST).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(records, dict):
        return {}
    result = {}
    for group, source in fingerprints.items():
        record = records.get(group)
        if not isinstance(record, dict) or record.get("source") != source:
            continue
        filename = record.get("filename")
        if not isinstance(filename, str) or Path(filename).name != filename or "/" in filename or "\\" in filename:
            continue
        wheel = path / filename
        try:
            if wheel_group(wheel) != group or wheel_sha(wheel) != record.get("sha256"):
                continue
            validate_wheel(wheel)
        except (OSError, ValueError, zipfile.BadZipFile, RuntimeError):
            continue
        result[group] = wheel
    return result


def _git(*args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True, timeout=30).strip()


def ensure_github_cli() -> None:
    """Install only with user consent; reuse gh's own credential storage."""
    if not shutil.which("gh") and sys.platform == "win32":
        # Installer paths may not be present in the current process's PATH.
        for base in (os.environ.get("ProgramFiles"), os.environ.get("LOCALAPPDATA")):
            if not base:
                continue
            for relative in ("GitHub CLI", "Programs/GitHub CLI", "Microsoft/WinGet/Links"):
                directory = Path(base) / relative
                if (directory / "gh.exe").is_file():
                    os.environ["PATH"] = str(directory) + os.pathsep + os.environ.get("PATH", "")
                    break
        if not shutil.which("gh") and shutil.which("winget"):
            answer = input("[WASM] Install official GitHub CLI using winget? [y/N] ").strip().lower()
            if answer in {"y", "yes"}:
                subprocess.run(
                    ["winget", "install", "--id", "GitHub.cli", "--exact", "--source", "winget",
                     "--accept-source-agreements", "--accept-package-agreements"],
                    check=True, timeout=600,
                )
                for base in (os.environ.get("ProgramFiles"), os.environ.get("LOCALAPPDATA")):
                    if base:
                        for relative in ("GitHub CLI", "Programs/GitHub CLI", "Microsoft/WinGet/Links"):
                            directory = Path(base) / relative
                            if (directory / "gh.exe").is_file():
                                os.environ["PATH"] = str(directory) + os.pathsep + os.environ.get("PATH", "")
    if not shutil.which("gh"):
        raise RuntimeError("GitHub CLI not found. Install it from https://cli.github.com/ and retry.")
    status = subprocess.run(
        ["gh", "auth", "status", "--hostname", "github.com"],
        capture_output=True, text=True, timeout=60,
    )
    if status.returncode:
        print("[WASM] GitHub authorization required. Approve the browser login.", flush=True)
        subprocess.run(
            ["gh", "auth", "login", "--hostname", "github.com", "--web", "--clipboard"],
            cwd=ROOT, check=True, timeout=600,
        )


def _gh_json(endpoint: str) -> dict:
    result = subprocess.run(["gh", "api", endpoint], cwd=ROOT, capture_output=True,
                            text=True, check=True, timeout=60)
    return json.loads(result.stdout)


def download_matching(path: Path, fingerprints: dict[str, str]) -> bool:
    if not shutil.which("gh"):
        print("[WASM] GitHub CLI unavailable.", flush=True)
        return False
    name = artifact_name(fingerprints)
    try:
        branch = subprocess.check_output(["git", "branch", "--show-current"], cwd=ROOT,
                                         text=True, timeout=15).strip()
        artifacts = _gh_json(f"repos/{REPOSITORY}/actions/artifacts?name={name}&per_page=30")
        for artifact in artifacts.get("artifacts", []):
            run_id = (artifact.get("workflow_run") or {}).get("id")
            if artifact.get("expired") or artifact.get("name") != name or not run_id:
                continue
            run = _gh_json(f"repos/{REPOSITORY}/actions/runs/{run_id}")
            if (run.get("conclusion") != "success"
                    or str(run.get("path", "")).split("@", 1)[0] not in TRUSTED_WORKFLOWS
                    or (run.get("head_repository") or {}).get("full_name") != REPOSITORY
                    or run.get("head_branch") not in {"main", branch}):
                continue
            with tempfile.TemporaryDirectory(prefix="download-", dir=path.parent) as directory:
                downloaded = Path(directory)
                subprocess.run(["gh", "run", "download", str(run_id), "--repo", REPOSITORY,
                                "--name", name, "--dir", str(downloaded)],
                               cwd=ROOT, check=True, timeout=300)
                wheels = valid_groups(downloaded, fingerprints)
                if set(wheels) != set(GROUPS):
                    continue
                verify_coverage(downloaded)
                for wheel in wheels.values():
                    shutil.copy2(wheel, path / wheel.name)
                print(f"[WASM] Retrieved source-matched wheels from successful run {run_id}.", flush=True)
                return True
    except (OSError, ValueError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        print(f"[WASM] CI retrieval unavailable ({type(exc).__name__}).", flush=True)
    return False


def build_missing(path: Path) -> None:
    relative = path.relative_to(ROOT).as_posix()
    if sys.platform == "win32":
        wsl = shutil.which("wsl.exe")
        if not wsl:
            raise RuntimeError("No WSL executable found.")
        subprocess.run([wsl, "--cd", str(ROOT), "--exec", "bash",
                        "scripts/web/build_wasm_wsl.sh", relative],
                       cwd=ROOT, check=True)
    else:
        subprocess.run(["bash", "scripts/web/build_wasm_wsl.sh", relative], cwd=ROOT, check=True)


def trigger_remote_wasm_build(branch: str | None = None) -> int:
    """Dispatch and wait for exactly this request, never a concurrent unrelated run."""
    ref = branch or _git("branch", "--show-current")
    if not ref:
        raise RuntimeError("Detached HEAD: switch to a pushed branch or use --allow-wsl.")
    native_paths = [
        ".python-version", "scripts/build/build_wasm_exts.py", "scripts/build/build_native_exts.py",
        ":(glob)src/fwmigrate/**/*.cpp", ":(glob)src/fwmigrate/**/*.h", ":(glob)src/fwmigrate/**/*.hpp",
    ]
    if _git("status", "--porcelain", "--untracked-files=all", "--", *native_paths):
        raise RuntimeError("Native build inputs have uncommitted changes. Commit/push them or use --allow-wsl.")
    head = _git("rev-parse", "HEAD")
    remote = _gh_json(f"repos/{REPOSITORY}/branches/{quote(ref, safe='')}")
    if (remote.get("commit") or {}).get("sha") != head:
        raise RuntimeError("Local HEAD does not match the remote branch. Push/pull explicitly or use --allow-wsl.")
    request_id = uuid.uuid4().hex
    title = f"WASM local {request_id}"
    print(f"[WASM] Dispatching remote build for {ref} ({head[:12]})...", flush=True)
    subprocess.run(
        ["gh", "workflow", "run", "build-static-web.yml", "--repo", REPOSITORY,
         "--ref", ref, "-f", "wasm_only=true", "-f", f"request_id={request_id}"],
        cwd=ROOT, check=True, timeout=60,
    )
    deadline = time.monotonic() + 180
    run_id = None
    while time.monotonic() < deadline:
        result = subprocess.run(
            ["gh", "run", "list", "--repo", REPOSITORY, "--workflow", "build-static-web.yml",
             "--branch", ref, "--event", "workflow_dispatch", "--limit", "50",
             "--json", "databaseId,displayTitle,headSha"],
            cwd=ROOT, capture_output=True, text=True, check=True, timeout=60,
        )
        for run in json.loads(result.stdout):
            if run.get("displayTitle") == title:
                if run.get("headSha") != head:
                    raise RuntimeError("Remote build resolved to a different commit; retry after syncing.")
                run_id = int(run["databaseId"])
                break
        if run_id is not None:
            break
        time.sleep(5)
    if run_id is None:
        raise RuntimeError("Dispatched WASM build did not appear in GitHub Actions.")
    print(f"[WASM] Monitoring https://github.com/{REPOSITORY}/actions/runs/{run_id}", flush=True)
    subprocess.run(
        ["gh", "run", "watch", str(run_id), "--repo", REPOSITORY, "--exit-status", "--interval", "10"],
        cwd=ROOT, check=True, timeout=REMOTE_TIMEOUT,
    )
    return run_id


def prepare(*, trigger_remote: bool = True, allow_wsl: bool = False) -> None:
    explicit = os.environ.get("FWMIGRATE_WASM_WHEEL")
    if explicit:
        verify_coverage(Path(explicit))
        print("[WASM] Validated explicitly supplied wheels.", flush=True)
        return

    fingerprints = source_fingerprints()
    MANAGED.parent.mkdir(parents=True, exist_ok=True)
    cached = valid_groups(MANAGED, fingerprints)
    if set(cached) == set(GROUPS):
        try:
            verify_coverage(MANAGED)
        except (OSError, ValueError, zipfile.BadZipFile, RuntimeError):
            pass
        else:
            print("[WASM] Up to date. Reusing all three wheel groups.", flush=True)
            return

    with tempfile.TemporaryDirectory(prefix="prepare-", dir=MANAGED.parent) as directory:
        staged = Path(directory)
        for wheel in cached.values():
            shutil.copy2(wheel, staged / wheel.name)
        downloaded = False
        try:
            ensure_github_cli()
            downloaded = download_matching(staged, fingerprints)
            if not downloaded and trigger_remote:
                run_id = trigger_remote_wasm_build()
                # Artifact indexing can lag briefly after a successful run.
                for attempt in range(6):
                    if download_matching(staged, fingerprints):
                        downloaded = True
                        break
                    if attempt < 5:
                        time.sleep(5)
                if not downloaded:
                    raise RuntimeError(f"Run {run_id} succeeded but no verified source-matched artifact was available.")
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, EOFError) as exc:
            if not allow_wsl:
                raise
            print(f"[WASM] Remote preparation unavailable: {exc}", flush=True)
        if not downloaded:
            if not allow_wsl:
                raise RuntimeError("No verified WASM artifact found. Use --allow-wsl for an explicit local build.")
            print("[WASM] Building missing/stale wheel groups using the pinned Linux toolchain.", flush=True)
            build_missing(staged)
        if source_fingerprints() != fingerprints:
            raise RuntimeError("Native build inputs changed during preparation; retry.")
        write_manifest(staged, fingerprints)
        # Publish only verified complete sets. Preserve previous cache on build failure.
        MANAGED.mkdir(parents=True, exist_ok=True)
        for old in MANAGED.glob("*.whl"):
            old.unlink()
        for wheel in staged.glob("*.whl"):
            shutil.move(wheel, MANAGED / wheel.name)
        os.replace(staged / MANIFEST, MANAGED / MANIFEST)
    print("[WASM] Prepared and verified all eight native extensions.", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--publish", type=Path, help="Write CI wheel manifest and print artifact name")
    parser.add_argument(
        "--trigger-remote",
        action="store_true",
        help="Deprecated compatibility flag: remote dispatch is now the default",
    )
    parser.add_argument("--allow-wsl", action="store_true", help="Allow a local WSL/Linux build if CI reuse fails")
    parser.add_argument("--no-remote", action="store_true", help="Do not dispatch a new GitHub Actions run")
    args = parser.parse_args()
    try:
        if args.publish:
            fingerprints = source_fingerprints()
            write_manifest(args.publish, fingerprints)
            print(artifact_name(fingerprints))
        else:
            prepare(trigger_remote=not args.no_remote, allow_wsl=args.allow_wsl)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, zipfile.BadZipFile, EOFError) as exc:
        print(f"[WASM] Preparation failed: {exc}", file=sys.stderr)
        print("Authenticate GitHub CLI or explicitly opt into WSL with --allow-wsl; "
              "alternatively set FWMIGRATE_WASM_WHEEL to trusted complete wheels.",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
