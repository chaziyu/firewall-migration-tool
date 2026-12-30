"""Tests for shared temporary storage lifecycle and guarded cleanup."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

import pytest

from fwmigrate.infrastructure.artifact_storage import (
    ArtifactSizeLimitError, ArtifactStorageBudget, ArtifactStorageBusyError, BoundedArtifactFile,
)
from fwmigrate.storage import (
    TemporaryStorage,
    is_contained_in,
    recover_orphaned_entries,
    safe_delete_path,
    try_acquire_owner_lock,
)


def test_safe_delete_is_idempotent_and_contained(tmp_path: Path) -> None:
    root = tmp_path / "managed"
    root.mkdir()
    child = root / "session1"
    child.mkdir()
    (child / "data.txt").write_text("hello", encoding="utf-8")

    assert safe_delete_path(child, allowed_root=root) is True
    assert not child.exists()
    # Second call succeeds idempotently.
    assert safe_delete_path(child, allowed_root=root) is True

    # Refuses to delete root itself or sibling outside root.
    outside = tmp_path / "outside"
    outside.mkdir()
    assert safe_delete_path(root, allowed_root=root) is False
    assert root.exists()
    assert safe_delete_path(outside, allowed_root=root) is False
    assert outside.exists()


def test_safe_delete_refuses_symlink(tmp_path: Path) -> None:
    root = tmp_path / "managed"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    sentinel = outside / "keep.txt"
    sentinel.write_text("preserve", encoding="utf-8")

    link = root / "link"
    try:
        os.symlink(outside, link, target_is_directory=True)
    except OSError:
        pytest.skip("Symlink creation requires elevated privileges on this Windows host.")

    assert safe_delete_path(link, allowed_root=root) is False
    assert sentinel.read_text(encoding="utf-8") == "preserve"


def test_safe_delete_reports_failure_when_path_remains(tmp_path: Path) -> None:
    root = tmp_path / "managed"
    root.mkdir()
    target = root / "locked"
    target.mkdir()
    (target / "file.bin").write_bytes(b"123")

    with patch("os.unlink", side_effect=PermissionError("busy")):
        assert safe_delete_path(target, allowed_root=root) is False
    assert target.exists()


def test_temporary_resource_defers_delete_until_last_user_exits(tmp_path: Path) -> None:
    storage = TemporaryStorage(tmp_path / "temp")
    sid = storage.new_session_id()
    res = storage.create(sid, "extraction")
    (res.path / "part.log").write_text("data", encoding="utf-8")
    closed = []
    res.add_close_callback(lambda: closed.append("closed"))

    with res.use():
        assert storage.release(res) is False
        assert res.pending_delete is True
        assert res.path.exists()
        with pytest.raises(RuntimeError):
            with res.use():
                pass

    assert res.deleted is True
    assert not res.path.exists()
    assert closed == ["closed"]


def test_task_scope_and_candidate_session_cleanup(tmp_path: Path) -> None:
    storage = TemporaryStorage(tmp_path / "temp")
    sid = storage.new_session_id()

    with storage.task_scope(sid) as task:
        upload = task.create_file("uploads", "archive.zip")
        upload.path.write_bytes(b"zip")
        extracted = task.create_dir("extraction")
        (extracted.path / "a.txt").write_text("ok", encoding="utf-8")
        task.transfer_to_session(extracted)

    assert not upload.path.exists()
    assert extracted.path.exists()

    # Failed candidate session is cleaned automatically.
    with pytest.raises(RuntimeError):
        with storage.candidate_session() as cand:
            cand_dir = storage.create(cand.session_id, "extraction")
            (cand_dir.path / "tmp.txt").write_text("bad", encoding="utf-8")
            raise RuntimeError("boom")
    assert not (storage.sessions_root / cand.session_id).exists()

    # Existing session remains untouched until explicitly closed.
    assert extracted.path.exists()
    assert storage.close(sid) is True
    assert not (storage.sessions_root / sid).exists()


def test_recover_skips_locked_and_removes_orphaned(tmp_path: Path) -> None:
    root = tmp_path / "temp"
    storage = TemporaryStorage(root)
    active_sid = storage.new_session_id()
    orphan_sid = storage.new_session_id()

    # Active session holds OS owner lock inside storage.
    active_dir = storage.session_dir(active_sid)
    (active_dir / "active.txt").write_text("live", encoding="utf-8")

    # Orphan directory has no lock holder.
    orphan_dir = storage.sessions_root / orphan_sid
    orphan_dir.mkdir(parents=True)
    (orphan_dir / "stale.txt").write_text("old", encoding="utf-8")

    # Simulate a second process/storage instance recovering.
    other = TemporaryStorage(root)
    report = other.recover(max_age_seconds=0)
    assert orphan_sid in report.removed
    assert active_sid in report.skipped_active
    assert not orphan_dir.exists()
    assert active_dir.exists()

    assert storage.close_all() is True
    assert not active_dir.exists()


def test_recover_respects_external_owner_lock(tmp_path: Path) -> None:
    root = tmp_path / "managed"
    root.mkdir()
    locked_dir = root / "entry-locked"
    locked_dir.mkdir()
    free_dir = root / "entry-free"
    free_dir.mkdir()

    lock = try_acquire_owner_lock(root / "entry-locked.owner.lock")
    assert lock is not None
    try:
        report = recover_orphaned_entries(root)
        assert "entry-locked" in report.skipped_active
        assert "entry-free" in report.removed
        assert locked_dir.exists()
        assert not free_dir.exists()
    finally:
        lock.release(remove_file=True)


def test_is_contained_in_rejects_traversal(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    assert is_contained_in(root / "a" / "b", root) is True
    assert is_contained_in(root / ".." / "escape", root) is False
    assert is_contained_in(root, root) is False


def test_tsf_cleanup_old_sessions_recovers_upload_files_and_skips_active(tmp_path: Path) -> None:
    import uuid
    from fwmigrate.application.tsf.sessions import TsfSessionManager
    from fwmigrate.tsf.extractor import cleanup_old_sessions

    root = tmp_path / "tsf_sessions"
    root.mkdir()
    active_sid = uuid.uuid4().hex
    orphan_sid = uuid.uuid4().hex
    (root / active_sid).mkdir()
    (root / orphan_sid).mkdir()
    stale_upload = root / f"_upload_{uuid.uuid4().hex}.zip"
    stale_upload.write_bytes(b"partial")

    manager = TsfSessionManager(sessions_root_provider=lambda: root)
    manager.mark_active(active_sid, total_bytes=10)
    try:
        removed = cleanup_old_sessions(max_age_hours=0.0, sessions_root=root)
        assert removed == 2
        assert (root / active_sid).exists()
        assert not (root / orphan_sid).exists()
        assert not stale_upload.exists()
    finally:
        manager.cleanup_all()
    assert not (root / active_sid).exists()


def test_update_staging_cleanup_is_transaction_aware(tmp_path: Path) -> None:
    import json
    import uuid
    from fwmigrate.web_support.update_service import cleanup_update_staging

    updates_root = tmp_path / "updates"
    updates_root.mkdir()
    legacy_root = tmp_path / "fw_migration_tool_update"
    legacy_root.mkdir()
    (legacy_root / "old.exe").write_bytes(b"old")

    healthy_id = uuid.uuid4().hex
    rollback_failed_id = uuid.uuid4().hex
    uncertain_id = uuid.uuid4().hex

    for aid, payload in (
        (healthy_id, json.dumps({"state": "healthy"})),
        (rollback_failed_id, json.dumps({"state": "rollback_failed"})),
        (uncertain_id, "{not-json"),
    ):
        d = updates_root / aid
        d.mkdir()
        (d / "transaction.json").write_text(payload, encoding="utf-8")

    result = cleanup_update_staging(
        updates_root=updates_root,
        legacy_root=legacy_root,
        legacy_max_age_seconds=0,
    )
    assert healthy_id in result["removed"]
    assert "fw_migration_tool_update" in result["removed"]
    assert rollback_failed_id in result["protected"]
    assert uncertain_id in result["protected"]
    assert not (updates_root / healthy_id).exists()
    assert not legacy_root.exists()
    assert (updates_root / rollback_failed_id).exists()
    assert (updates_root / uncertain_id).exists()


def test_fmc_cleanup_stale_upload_dirs_respects_owner_lock(tmp_path: Path) -> None:
    from fwmigrate.application.source.cisco_ftd.fmc.backup.workspace import cleanup_stale_upload_dirs

    active_dir = tmp_path / "fwmigrate-fmc-upload-active"
    orphan_dir = tmp_path / "fwmigrate-fmc-upload-orphan"
    active_dir.mkdir()
    orphan_dir.mkdir()
    (orphan_dir / "source.tar").write_bytes(b"tar")

    lock = try_acquire_owner_lock(tmp_path / "fwmigrate-fmc-upload-active.owner.lock")
    assert lock is not None
    try:
        removed = cleanup_stale_upload_dirs(max_age_seconds=0, temp_dir=tmp_path)
        assert removed == 1
        assert active_dir.exists()
        assert not orphan_dir.exists()
    finally:
        lock.release(remove_file=True)


def test_session_close_endpoint_lifecycle(tmp_path: Path) -> None:
    from fwmigrate.web import create_app

    app = create_app({
        "WEB_MODE": "local",
        "TSF_SESSIONS_DIR": str(tmp_path / "tsf"),
    })
    client = app.test_client()
    resp = client.post("/api/session/close")
    assert resp.status_code == 200
    assert resp.get_json() == {"success": True}

    public_app = create_app({"WEB_MODE": "public"})
    pub_resp = public_app.test_client().post("/api/session/close")
    assert pub_resp.status_code == 403


def test_artifact_lifecycle():
    budget = ArtifactStorageBudget(max_artifact_bytes=32, max_total_bytes=32)
    with BoundedArtifactFile(budget, spool_threshold_bytes=4) as artifact:
        artifact.write(b"0123456789")
        assert artifact.seal_for_transfer() == 10
        assert artifact.read() == b"0123456789"
    assert budget.reserved_bytes == 0


def test_artifact_storage_limits():
    budget = ArtifactStorageBudget(max_artifact_bytes=8, max_total_bytes=8)
    with BoundedArtifactFile(budget, spool_threshold_bytes=4) as artifact:
        with pytest.raises(ArtifactSizeLimitError):
            artifact.write(b"012345678")
        with pytest.raises(ArtifactSizeLimitError):
            artifact.truncate(9)
        with pytest.raises(ArtifactStorageBusyError):
            BoundedArtifactFile(budget, spool_threshold_bytes=4)

    with BoundedArtifactFile(budget, spool_threshold_bytes=4):
        pass
    assert budget.reserved_bytes == 0
