"""Validate local release preconditions, artifacts, signatures, and metadata."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.release.check_version import verify_release_version
from scripts.release.sign_release_manifest import trusted_public_key, verify_update_package


def read_project_version(root: Path = ROOT) -> str:
    data = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    version = str(data["project"]["version"]).strip()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError(f"Invalid semantic version in pyproject.toml: {version!r}")
    return version


def _run_git(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )


def get_working_tree_status(root: Path = ROOT) -> str:
    proc = _run_git(root, "status", "--porcelain")
    if proc.returncode != 0:
        raise RuntimeError(f"git status failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


def ensure_clean_working_tree(root: Path = ROOT) -> None:
    status = get_working_tree_status(root)
    if status:
        raise RuntimeError(
            "Git working tree is not clean. Commit or stash all changes before releasing:\n"
            + status
        )


def resolve_head_commit(root: Path = ROOT) -> str:
    head_proc = _run_git(root, "rev-parse", "HEAD")
    if head_proc.returncode != 0:
        raise RuntimeError(f"Failed to resolve HEAD commit: {head_proc.stderr.strip()}")
    local_sha = head_proc.stdout.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{40}", local_sha):
        raise RuntimeError(f"Unexpected HEAD commit SHA: {local_sha!r}")
    return local_sha


def verify_commit_matches_remote_main(
    root: Path = ROOT,
    *,
    remote: str = "origin",
    branch: str = "main",
) -> str:
    local_sha = resolve_head_commit(root)

    remote_proc = _run_git(root, "ls-remote", remote, f"refs/heads/{branch}")
    if remote_proc.returncode != 0 or not remote_proc.stdout.strip():
        raise RuntimeError(
            f"Failed to query {remote}/{branch}: {remote_proc.stderr.strip() or 'no ref returned'}"
        )
    remote_sha = remote_proc.stdout.strip().split()[0].lower()
    if local_sha != remote_sha:
        raise RuntimeError(
            f"Local HEAD ({local_sha}) does not match {remote}/{branch} ({remote_sha}). "
            "Pull or push before releasing."
        )
    return local_sha


def ensure_tag_available(
    tag: str,
    root: Path = ROOT,
    *,
    remote: str = "origin",
) -> None:
    local_tag = _run_git(root, "rev-parse", "-q", "--verify", f"refs/tags/{tag}")
    if local_tag.returncode == 0:
        raise RuntimeError(f"Release tag already exists locally: {tag}")
    remote_tag = _run_git(root, "ls-remote", "--exit-code", "--tags", remote, f"refs/tags/{tag}")
    if remote_tag.returncode == 0:
        raise RuntimeError(f"Release tag already exists on {remote}: {tag}")
    if remote_tag.returncode != 2:
        raise RuntimeError(
            f"Could not verify whether tag {tag} exists on {remote}: {remote_tag.stderr.strip()}"
        )


def ensure_path_outside_repo(candidate: Path, root: Path = ROOT, *, label: str = "Secret") -> None:
    resolved_candidate = candidate.resolve()
    resolved_root = root.resolve()
    try:
        resolved_candidate.relative_to(resolved_root)
    except ValueError:
        return
    raise ValueError(
        f"{label} path must be stored outside the repository and build caches: {resolved_candidate}"
    )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_release_metadata(
    metadata_path: Path,
    *,
    version: str,
    commit: str,
    installer_path: Path,
    checksum_path: Path,
    signature_path: Path | None = None,
    dirty: bool = False,
) -> dict[str, object]:
    payload: dict[str, object] = {
        "schema_version": 1,
        "version": version,
        "tag": f"v{version}",
        "commit": commit,
        "dirty": bool(dirty),
        "installer_name": installer_path.name,
        "installer_sha256": sha256_file(installer_path),
        "checksum_file": checksum_path.name,
        "checksum_sha256": sha256_file(checksum_path),
        "signed_manifest": bool(signature_path and signature_path.is_file()),
        "built_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    metadata_path.parent.mkdir(parents=True, exist_ok=True)
    metadata_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


def validate_release_artifacts(
    installer_dir: Path,
    *,
    expected_version: str,
    expected_commit: str | None = None,
    require_signature: bool = True,
    require_clean: bool = True,
    metadata_path: Path | None = None,
) -> Path:
    expected_tag = f"v{expected_version}"
    expected_name = f"FirewallMigrationTool-Setup-{expected_version}.exe"
    installers = sorted(p for p in installer_dir.glob("FirewallMigrationTool-Setup-*.exe") if p.is_file())
    if not installers:
        raise FileNotFoundError(f"No installer found in {installer_dir}")
    if len(installers) > 1 or installers[0].name != expected_name:
        names = ", ".join(p.name for p in installers)
        raise RuntimeError(f"Stale or unexpected installers in {installer_dir}: {names} (expected {expected_name})")

    installer_path = installers[0]
    verify_release_version(expected_tag, installer_path)

    checksum_path = installer_dir / "SHA256SUMS.txt"
    if not checksum_path.is_file():
        raise FileNotFoundError(f"Missing checksum manifest: {checksum_path}")
    manifest_bytes = checksum_path.read_bytes()
    lines = [line for line in manifest_bytes.decode("utf-8").splitlines() if line.strip()]
    if len(lines) != 1:
        raise RuntimeError(f"Expected 1 entry in {checksum_path}, found {len(lines)}")
    match = re.fullmatch(r"([0-9a-f]{64})  (FirewallMigrationTool-Setup-[^/\\]+\.exe)", lines[0])
    if not match or match.group(2) != expected_name:
        raise RuntimeError(f"Invalid checksum manifest entry: {lines[0]!r}")
    actual_sha = sha256_file(installer_path)
    if match.group(1) != actual_sha:
        raise RuntimeError(f"Checksum mismatch for {expected_name}: manifest={match.group(1)} actual={actual_sha}")

    signature_path = installer_dir / "SHA256SUMS.txt.sig"
    if require_signature:
        if not signature_path.is_file():
            raise FileNotFoundError(f"Missing signed updater manifest: {signature_path}")
        sig_bytes = signature_path.read_bytes()
        installer_bytes = installer_path.read_bytes()
        if not verify_update_package(manifest_bytes, sig_bytes, installer_bytes, expected_name, trusted_public_key()):
            raise RuntimeError("Signed updater manifest failed cryptographic verification.")

    if metadata_path is not None:
        if not metadata_path.is_file():
            raise FileNotFoundError(f"Missing release build metadata: {metadata_path}")
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        if metadata.get("version") != expected_version:
            raise RuntimeError(
                f"Metadata version mismatch: {metadata.get('version')!r} != {expected_version!r}"
            )
        if expected_commit and metadata.get("commit") != expected_commit:
            raise RuntimeError(
                f"Metadata commit mismatch: {metadata.get('commit')!r} != {expected_commit!r}"
            )
        if metadata.get("installer_sha256") != actual_sha:
            raise RuntimeError("Stale installer detected: SHA-256 does not match release metadata.")
        if require_clean:
            dirty_flag = metadata.get("dirty")
            if dirty_flag is True:
                raise RuntimeError(
                    "Cannot publish artifact built from a dirty working tree. "
                    "Rebuild from a clean checkout matching remote main before publishing."
                )
            if dirty_flag is not False:
                raise RuntimeError(
                    "Cannot publish artifact with unknown source tree provenance "
                    "(missing 'dirty' flag in release metadata). "
                    "Rebuild from a clean checkout matching remote main before publishing."
                )

    return installer_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-git", action="store_true", help="Verify clean tree, remote main match, and tag availability.")
    parser.add_argument("--allow-existing-tag", action="store_true", help="Permit a prototype rebuild or explicit replacement.")
    parser.add_argument("--allow-dirty", action="store_true", help="Allow uncommitted changes and unpushed commits for local builds.")
    parser.add_argument("--dirty", action="store_true", help="Record dirty source tree status in release metadata.")
    parser.add_argument("--validate-artifacts", action="store_true", help="Validate installer, checksums, signature, and metadata.")
    parser.add_argument("--write-metadata", action="store_true", help="Write release-metadata.json for built artifacts.")
    parser.add_argument("--installer-dir", type=Path, default=ROOT / "installer")
    parser.add_argument("--metadata", type=Path, default=ROOT / "installer/build/release-metadata.json")
    parser.add_argument("--version", default=None)
    parser.add_argument("--commit", default=None)
    parser.add_argument("--no-signature", action="store_true", help="Allow missing SHA256SUMS.txt.sig (for dry-run or local build without key).")
    args = parser.parse_args(argv)

    version = args.version or read_project_version(ROOT)
    tag = f"v{version}"

    if args.check_git:
        if args.allow_dirty:
            commit = resolve_head_commit(ROOT)
            dirty = bool(get_working_tree_status(ROOT))
            if dirty:
                print(
                    f"WARNING: Git working tree is dirty. Local build {tag} @ {commit} "
                    "will not be eligible for publication.",
                    file=sys.stderr,
                )
            print(f"Local build checks passed: {tag} @ {commit} (dirty={str(dirty).lower()})")
        else:
            ensure_clean_working_tree(ROOT)
            commit = verify_commit_matches_remote_main(ROOT)
            if not args.allow_existing_tag:
                ensure_tag_available(tag, ROOT)
            print(f"Git release checks passed: {tag} @ {commit}")

    if args.write_metadata:
        if args.commit:
            commit = args.commit
        elif args.allow_dirty:
            commit = resolve_head_commit(ROOT)
        else:
            commit = verify_commit_matches_remote_main(ROOT)
        dirty = bool(args.dirty)
        installer_path = args.installer_dir / f"FirewallMigrationTool-Setup-{version}.exe"
        checksum_path = args.installer_dir / "SHA256SUMS.txt"
        signature_path = args.installer_dir / "SHA256SUMS.txt.sig"
        meta = write_release_metadata(
            args.metadata,
            version=version,
            commit=commit,
            installer_path=installer_path,
            checksum_path=checksum_path,
            signature_path=signature_path if signature_path.is_file() else None,
            dirty=dirty,
        )
        print(f"Wrote release metadata: {args.metadata} ({meta['installer_sha256']}, dirty={meta['dirty']})")

    if args.validate_artifacts:
        installer_path = validate_release_artifacts(
            args.installer_dir,
            expected_version=version,
            expected_commit=args.commit,
            require_signature=not args.no_signature,
            require_clean=not args.allow_dirty,
            metadata_path=args.metadata,
        )
        print(f"Validated release artifacts for {tag}: {installer_path.name}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
