"""Critical desktop release runtime and safety contracts."""

import hashlib
import json

import pytest
from cryptography.hazmat.primitives import serialization

from scripts.acceptance.validate_desktop_acceptance_evidence import REQUIRED_OUTCOMES, validate_evidence
from scripts.desktop_version import verify_versions
from scripts.release import publish_local_release as publisher
from scripts.release import sign_release_manifest as signer
from scripts.release.check_release_manifest_key_pair import key_pair_matches
from scripts.release.check_version import verify_release_version
from scripts.release.generate_checksums import generate_checksums
from scripts.release.validate_release import (
    read_project_version,
    sha256_file,
    validate_release_artifacts,
    write_release_metadata,
)

pytestmark = pytest.mark.packaging


def test_release_version(tmp_path):
    version = read_project_version()
    installer = tmp_path / f"FirewallMigrationTool-Setup-{version}.exe"
    installer.write_bytes(b"installer")
    assert verify_release_version(f"v{version}", installer) == version
    with pytest.raises(ValueError):
        verify_release_version("invalid-tag", installer)
    with pytest.raises(ValueError):
        verify_release_version(f"v{version}", tmp_path / "wrong.exe")

    actual = {"FileVersion": version, "ProductVersion": version,
              "fixed FileVersion": f"{version}.0", "fixed ProductVersion": f"{version}.0"}
    verify_versions(actual, version)
    for field in actual:
        with pytest.raises(ValueError):
            verify_versions({**actual, field: "invalid-version"}, version)


def test_artifact_integrity(tmp_path):
    version = read_project_version()
    installer = tmp_path / f"FirewallMigrationTool-Setup-{version}.exe"
    def validate():
        return validate_release_artifacts(
            tmp_path, expected_version=version, require_signature=False,
        )
    with pytest.raises(FileNotFoundError):
        validate()
    installer.write_bytes(b"installer")
    with pytest.raises(FileNotFoundError):
        validate()
    manifest = generate_checksums(tmp_path, "*.exe", "SHA256SUMS.txt")
    assert validate() == installer
    with pytest.raises(FileNotFoundError):
        validate_release_artifacts(tmp_path, expected_version=version)
    installer.write_bytes(b"tampered!")
    with pytest.raises(RuntimeError, match="Checksum mismatch"):
        validate()
    installer.write_bytes(b"installer")
    stale = tmp_path / "FirewallMigrationTool-Setup-stale.exe"
    stale.write_bytes(b"stale")
    with pytest.raises(RuntimeError, match="Stale or unexpected"):
        validate()
    stale.unlink()
    manifest.unlink()
    with pytest.raises(FileNotFoundError):
        validate()


def test_release_signature(rsa_3072_keypair, monkeypatch):
    key, unrelated = rsa_3072_keypair

    def pem(private_key):
        return private_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
        )

    public = key.public_key()
    modulus = public.public_numbers().n.to_bytes(384, "big").hex()
    header = f'kUpdateManifestPublicModulusHex[] = "{modulus}";'
    assert key_pair_matches(pem(key), header)
    assert not key_pair_matches(pem(unrelated), header)
    monkeypatch.setattr(signer, "trusted_public_key", lambda: public)
    installer, filename = b"installer", "FirewallMigrationTool-Setup-1.2.3.exe"
    manifest = f"{hashlib.sha256(installer).hexdigest()}  {filename}\n".encode()
    signature = signer.sign_manifest(manifest, pem(key))
    assert signer.verify_update_package(manifest, signature, installer, filename, public)
    for bad_manifest, bad_signature, bad_installer, trust in (
        (manifest + b"\n", signature, installer, public),
        (manifest, b"", installer, public),
        (manifest, signature, b"tampered!", public),
        (manifest, signature, installer, unrelated.public_key()),
    ):
        assert not signer.verify_update_package(bad_manifest, bad_signature, bad_installer, filename, trust)
    with pytest.raises(ValueError):
        signer.sign_manifest(manifest, pem(unrelated))


def test_publication_safety(tmp_path, monkeypatch):
    version, commit, old = read_project_version(), "a" * 40, "b" * 40
    installer = tmp_path / f"FirewallMigrationTool-Setup-{version}.exe"
    installer.write_bytes(b"installer")
    checksum = generate_checksums(tmp_path, "*.exe", "SHA256SUMS.txt")
    metadata = tmp_path / "release-metadata.json"
    meta = write_release_metadata(
        metadata, version=version, commit=commit, installer_path=installer, checksum_path=checksum,
    )

    def validate(**kwargs):
        return validate_release_artifacts(
            tmp_path, expected_version=version, require_signature=False, metadata_path=metadata, **kwargs,
        )

    assert validate(expected_commit=commit) == installer
    with pytest.raises(RuntimeError, match="Metadata commit mismatch"):
        validate(expected_commit=old)
    metadata.write_text(json.dumps({**meta, "dirty": True}), encoding="utf-8")
    assert validate(expected_commit=commit, require_clean=False) == installer
    with pytest.raises(RuntimeError, match="dirty working tree"):
        validate(expected_commit=commit)
    metadata.write_text(json.dumps({k: v for k, v in meta.items() if k != "dirty"}), encoding="utf-8")
    with pytest.raises(RuntimeError, match="unknown source tree provenance"):
        validate(expected_commit=commit)

    tag = f"v{version}"
    existing = {"id": 1, "draft": False}
    releases = {tag: existing}
    assets = [installer, checksum]
    uploaded = [{"name": p.name, "state": "uploaded", "size": p.stat().st_size,
                 "digest": f"sha256:{sha256_file(p)}"} for p in assets]

    def run(*args, **kwargs):
        if args[:3] == ("git", "remote", "get-url"):
            return "https://github.com/example/tool.git"
        if args[:3] == ("gh", "release", "create"):
            releases[args[3]] = {"id": 2, "draft": True, "assets": uploaded}
            return ""
        pytest.fail(f"Unsafe publication command: {args}")

    monkeypatch.setattr(publisher, "run", run)
    monkeypatch.setattr(publisher, "remote_tag", lambda _: old)
    monkeypatch.setattr(publisher, "releases", lambda _: releases.copy())
    monkeypatch.setattr(publisher, "ensure_clean_working_tree", lambda: None)
    monkeypatch.setattr(publisher, "verify_commit_matches_remote_main", lambda: old)
    with pytest.raises(RuntimeError, match="replace-existing"):
        publisher.publish(tag, commit, assets)
    digest = uploaded[0]["digest"]
    uploaded[0]["digest"] = "sha256:wrong"
    with pytest.raises(RuntimeError, match="Draft asset verification failed"):
        publisher.publish(tag, commit, assets, replace_existing=True)
    uploaded[0]["digest"] = digest
    with pytest.raises(RuntimeError, match="Main changed"):
        publisher.publish(tag, commit, assets, replace_existing=True)
    assert releases[tag] == existing


def test_acceptance_gate():
    evidence = {"schema_version": 1, "status": "passed", "cleanup_status": "cleaned",
                "outcomes": sorted(REQUIRED_OUTCOMES)}
    assert not validate_evidence(evidence, "success")
    for outcome in ("skipped", "failure"):
        assert validate_evidence(evidence, outcome)
    for invalid in (None, {**evidence, "status": "failed"},
                    {**evidence, "cleanup_status": "failed"},
                    {**evidence, "outcomes": evidence["outcomes"][:-1]}):
        assert validate_evidence(invalid, "success")
