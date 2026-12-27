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
import zipfile

from scripts.build.build_native_exts import ROOT, native_extension_sources
from scripts.build.build_wasm_exts import (
    DEFAULT_OUT, GROUPS, PYODIDE_BUILD_VERSION, PYODIDE_VERSION, WASM_ABI,
    validate_wheel, verify_split, wheel_group,
)

REPOSITORY = "chaziyu/firewall-migration-tool"
MANIFEST = "wasm-build.json"
MANAGED = DEFAULT_OUT / "managed"


def source_fingerprints() -> dict[str, str]:
    common = [
        ROOT / ".python-version",
        ROOT / "scripts/build/build_wasm_exts.py",
        ROOT / "scripts/build/build_native_exts.py",
    ]
    for suffix in ("*.h", "*.hpp"):
        common.extend((ROOT / "src/fwmigrate").rglob(suffix))
    result = {}
    for group, names in GROUPS.items():
        files = common + [path for name, paths in native_extension_sources()
                          if name.rsplit(".", 1)[-1] in names for path in paths]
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


def _gh_json(endpoint: str) -> dict:
    result = subprocess.run(["gh", "api", endpoint], cwd=ROOT, capture_output=True,
                            text=True, check=True, timeout=60)
    return json.loads(result.stdout)


def download_matching(path: Path, fingerprints: dict[str, str]) -> bool:
    if not shutil.which("gh"):
        print("[WASM] GitHub CLI unavailable; trying local WSL build.", flush=True)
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
                    or run.get("path") != ".github/workflows/build-static-web.yml"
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
        print(f"[WASM] CI retrieval unavailable ({type(exc).__name__}); trying local build.", flush=True)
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


def prepare() -> None:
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
        if not download_matching(staged, fingerprints):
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
    args = parser.parse_args()
    try:
        if args.publish:
            fingerprints = source_fingerprints()
            write_manifest(args.publish, fingerprints)
            print(artifact_name(fingerprints))
        else:
            prepare()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        print(f"[WASM] Preparation failed: {exc}", file=sys.stderr)
        print("Use authenticated GitHub CLI (gh auth login), a configured WSL Linux distro "
              "with uv or Python 3.14, or FWMIGRATE_WASM_WHEEL pointing to trusted complete wheels.",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
