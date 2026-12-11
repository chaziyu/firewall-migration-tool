from pathlib import Path

import pytest

from fwmigrate.runtime.tokens import ArtifactStore, FileTokenStore, MigrationArtifactStore


def test_file_token_is_bounded_and_consumed_once(tmp_path: Path):
    selected = tmp_path / "config.conf"
    selected.write_text("config system global", encoding="utf-8")
    store = FileTokenStore(max_bytes=64)

    token = store.register(selected)

    assert store.consume_text(token) == ("config system global", "config.conf")
    with pytest.raises(ValueError, match="invalid or expired"):
        store.consume_text(token)


def test_file_token_rejects_oversized_input(tmp_path: Path):
    selected = tmp_path / "large.conf"
    selected.write_bytes(b"x" * 65)
    store = FileTokenStore(max_bytes=64)

    with pytest.raises(ValueError, match="exceeds"):
        store.register(selected)


def test_artifact_token_saves_atomically_and_is_consumed_once(tmp_path: Path):
    store = ArtifactStore()
    try:
        artifact = store.create_with("report.xlsx", lambda output: output.write(b"workbook"))
        destination = tmp_path / "report.xlsx"

        result = store.save(artifact["artifact_token"], destination)

        assert result["saved"] is True
        assert destination.read_bytes() == b"workbook"
        with pytest.raises(ValueError, match="invalid or expired"):
            store.save(artifact["artifact_token"], destination)
    finally:
        store.close()


def test_migration_artifact_token_is_bound_to_pair_and_source():
    now = [10.0]
    store = MigrationArtifactStore(ttl_seconds=5, max_entries=2, clock=lambda: now[0])
    artifact = {"files": {"config.set": {"content": "set x"}}}
    token = store.put("fortigate_to_palo_alto", "a" * 64, artifact)

    assert store.get(token, "fortigate_to_palo_alto", "a" * 64) == artifact
    with pytest.raises(ValueError, match="another migration or source"):
        store.get(token, "palo_alto_to_fortigate", "a" * 64)
    with pytest.raises(ValueError, match="another migration or source"):
        store.get(token, "fortigate_to_palo_alto", "b" * 64)
    now[0] += 6
    with pytest.raises(ValueError, match="invalid or expired"):
        store.get(token, "fortigate_to_palo_alto", "a" * 64)
