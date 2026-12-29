"""Tests for local release validation and security checks."""

from __future__ import annotations

from pathlib import Path
import pytest

pytestmark = pytest.mark.packaging

from scripts.release.generate_checksums import generate_checksums
from scripts.release.validate_release import (
    ensure_path_outside_repo,
    read_project_version,
    validate_release_artifacts,
    write_release_metadata,
)


def test_ensure_path_outside_repo_rejects_repo_and_build_cache_paths(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "installer/build").mkdir(parents=True)
    inside = repo / "installer/build/key.pem"
    inside.write_text("secret", encoding="utf-8")
    outside = tmp_path / "secrets/key.pem"
    outside.parent.mkdir(parents=True)
    outside.write_text("secret", encoding="utf-8")

    ensure_path_outside_repo(outside, repo, label="Key")
    with pytest.raises(ValueError, match="outside the repository"):
        ensure_path_outside_repo(inside, repo, label="Key")


def test_validate_release_artifacts_rejects_stale_installers_and_mismatched_metadata(tmp_path: Path) -> None:
    version = read_project_version()
    installer = tmp_path / f"FirewallMigrationTool-Setup-{version}.exe"
    installer.write_bytes(b"MZ-valid-installer")
    checksum = generate_checksums(tmp_path, "FirewallMigrationTool-Setup-*.exe", "SHA256SUMS.txt")
    metadata = tmp_path / "release-metadata.json"
    commit = "a" * 40
    write_release_metadata(
        metadata,
        version=version,
        commit=commit,
        installer_path=installer,
        checksum_path=checksum,
        signature_path=None,
    )

    assert (
        validate_release_artifacts(
            tmp_path,
            expected_version=version,
            expected_commit=commit,
            require_signature=False,
            metadata_path=metadata,
        )
        == installer
    )

    with pytest.raises(RuntimeError, match="Metadata commit mismatch"):
        validate_release_artifacts(
            tmp_path,
            expected_version=version,
            expected_commit="b" * 40,
            require_signature=False,
            metadata_path=metadata,
        )

    stale_version = "0.0.2" if version == "0.0.1" else "0.0.1"
    stale = tmp_path / f"FirewallMigrationTool-Setup-{stale_version}.exe"
    stale.write_bytes(b"MZ-stale")
    with pytest.raises(RuntimeError, match="Stale or unexpected installers"):
        validate_release_artifacts(
            tmp_path,
            expected_version=version,
            expected_commit=commit,
            require_signature=False,
            metadata_path=metadata,
        )


def test_validate_release_artifacts_rejects_dirty_or_unknown_provenance_for_publish(tmp_path: Path) -> None:
    import json

    version = read_project_version()
    installer = tmp_path / f"FirewallMigrationTool-Setup-{version}.exe"
    installer.write_bytes(b"MZ-valid-installer")
    checksum = generate_checksums(tmp_path, "FirewallMigrationTool-Setup-*.exe", "SHA256SUMS.txt")
    metadata = tmp_path / "release-metadata.json"
    commit = "a" * 40

    meta = write_release_metadata(
        metadata,
        version=version,
        commit=commit,
        installer_path=installer,
        checksum_path=checksum,
        signature_path=None,
        dirty=True,
    )
    assert meta["dirty"] is True

    # Allowed when require_clean=False (local Build Only).
    assert (
        validate_release_artifacts(
            tmp_path,
            expected_version=version,
            expected_commit=commit,
            require_signature=False,
            require_clean=False,
            metadata_path=metadata,
        )
        == installer
    )

    # Rejected when require_clean=True (publication / option 3).
    with pytest.raises(RuntimeError, match="dirty working tree"):
        validate_release_artifacts(
            tmp_path,
            expected_version=version,
            expected_commit=commit,
            require_signature=False,
            require_clean=True,
            metadata_path=metadata,
        )

    # Missing dirty field fails closed on publish.
    legacy_meta = json.loads(metadata.read_text(encoding="utf-8"))
    legacy_meta.pop("dirty")
    metadata.write_text(json.dumps(legacy_meta), encoding="utf-8")
    with pytest.raises(RuntimeError, match="unknown source tree provenance"):
        validate_release_artifacts(
            tmp_path,
            expected_version=version,
            expected_commit=commit,
            require_signature=False,
            require_clean=True,
            metadata_path=metadata,
        )


def test_validate_release_cli_allow_dirty_skips_remote_and_warns(monkeypatch, capsys) -> None:
    from scripts.release import validate_release

    commit = "c" * 40
    monkeypatch.setattr(validate_release, "resolve_head_commit", lambda root=validate_release.ROOT: commit)
    monkeypatch.setattr(validate_release, "get_working_tree_status", lambda root=validate_release.ROOT: " M file.py")
    monkeypatch.setattr(
        validate_release,
        "verify_commit_matches_remote_main",
        lambda *args, **kwargs: pytest.fail("Should not query remote main when --allow-dirty is set"),
    )
    monkeypatch.setattr(
        validate_release,
        "ensure_tag_available",
        lambda *args, **kwargs: pytest.fail("Should not check tag availability when --allow-dirty is set"),
    )

    rc = validate_release.main(["--check-git", "--allow-dirty", "--version", "0.0.1"])
    assert rc == 0
    captured = capsys.readouterr()
    assert "WARNING: Git working tree is dirty." in captured.err
    assert f"Local build checks passed: v0.0.1 @ {commit} (dirty=true)" in captured.out
