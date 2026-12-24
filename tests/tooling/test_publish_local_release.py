"""Exercise publication ordering without touching GitHub or remote tags."""

from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts.release import publish_local_release as publisher
from scripts.release.validate_release import sha256_file

pytestmark = pytest.mark.packaging

TAG = "v0.0.1"
COMMIT = "a" * 40
OLD = "b" * 40
STAGE = "fwmigrate-staging-test"


def fake_release(monkeypatch, tmp_path: Path, *, old=True, bad_digest=False, main=COMMIT):
    files = [tmp_path / name for name in ("FirewallMigrationTool-Setup-0.0.1.exe", "SHA256SUMS.txt", "SHA256SUMS.txt.sig")]
    for path in files:
        path.write_bytes(path.name.encode())
    assets = [{"name": p.name, "state": "uploaded", "size": p.stat().st_size,
               "digest": f"sha256:{sha256_file(p)}"} for p in files]
    if bad_digest:
        assets[0]["digest"] = "sha256:wrong"
    state = {"tag": OLD if old else "", "releases": {TAG: {"id": 1, "draft": False}} if old else {}}
    calls = []

    def run(*args, **kwargs):
        calls.append(args)
        if args[:3] == ("git", "remote", "get-url"):
            return "https://github.com/example/tool.git"
        if args[:3] == ("gh", "release", "create"):
            state["releases"][STAGE] = {"id": 2, "draft": True, "assets": assets}
        elif args[:2] == ("git", "push"):
            state["tag"] = COMMIT
        elif "DELETE" in args:
            del state["releases"][TAG]
        elif "PATCH" in args:
            state["releases"][TAG] = {**state["releases"].pop(STAGE), "draft": False}
        else:
            pytest.fail(f"Unexpected command: {args}")
        return ""

    monkeypatch.setattr(publisher, "run", run)
    monkeypatch.setattr(publisher, "remote_tag", lambda tag: state["tag"])
    monkeypatch.setattr(publisher, "releases", lambda repo: state["releases"].copy())
    monkeypatch.setattr(publisher, "ensure_clean_working_tree", lambda: None)
    monkeypatch.setattr(publisher, "verify_commit_matches_remote_main", lambda: main)
    monkeypatch.setattr(publisher, "uuid4", lambda: SimpleNamespace(hex="test"))
    return files, state, calls


def test_same_tag_requires_explicit_replacement(monkeypatch, tmp_path):
    files, state, calls = fake_release(monkeypatch, tmp_path)
    with pytest.raises(RuntimeError, match="replace-existing"):
        publisher.publish(TAG, COMMIT, files)
    assert state["tag"] == OLD
    assert len(calls) == 2


def test_replacement_stages_before_tag_move_and_release_deletion(monkeypatch, tmp_path):
    files, state, calls = fake_release(monkeypatch, tmp_path)
    publisher.publish(TAG, COMMIT, files, replace_existing=True)
    assert calls[2][:4] == ("gh", "release", "create", STAGE)
    assert calls[3] == ("git", "push", f"--force-with-lease=refs/tags/{TAG}:{OLD}",
                        "origin", f"{COMMIT}:refs/tags/{TAG}")
    assert "DELETE" in calls[4] and calls[4][-1].endswith("/1")
    assert "PATCH" in calls[5] and f"tag_name={TAG}" in calls[5]
    assert state["tag"] == COMMIT
    assert list(state["releases"]) == [TAG]
    assert state["releases"][TAG]["draft"] is False


def test_new_tag_uses_empty_lease_and_does_not_delete_release(monkeypatch, tmp_path):
    files, state, calls = fake_release(monkeypatch, tmp_path, old=False)
    publisher.publish(TAG, COMMIT, files)
    assert f"--force-with-lease=refs/tags/{TAG}:" in calls[3]
    assert not any("DELETE" in args for args in calls)
    assert state["releases"][TAG]["id"] == 2


@pytest.mark.parametrize("bad_digest,main", [(True, COMMIT), (False, OLD)])
def test_failed_staging_or_stale_main_preserves_old_release(monkeypatch, tmp_path, bad_digest, main):
    files, state, calls = fake_release(monkeypatch, tmp_path, bad_digest=bad_digest, main=main)
    with pytest.raises(RuntimeError):
        publisher.publish(TAG, COMMIT, files, replace_existing=True)
    assert state["tag"] == OLD and state["releases"][TAG]["id"] == 1
    assert not any(args[:2] == ("git", "push") or "DELETE" in args for args in calls)


def test_immutable_release_is_not_replaced(monkeypatch, tmp_path):
    files, state, calls = fake_release(monkeypatch, tmp_path)
    state["releases"][TAG]["immutable"] = True
    with pytest.raises(RuntimeError, match="immutable"):
        publisher.publish(TAG, COMMIT, files, replace_existing=True)
    assert len(calls) == 2


@pytest.mark.parametrize("url", ["https://github.com/example/tool.git", "git@github.com:example/tool.git",
                                 "ssh://git@github.com/example/tool", "https://github.com/example/tool"])
def test_origin_repository_name(url):
    assert publisher.repository_name(url) == "example/tool"
