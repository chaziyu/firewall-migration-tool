"""Tests for centralized frontend dependency management and build locking."""

from __future__ import annotations

from pathlib import Path
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from scripts.build import desktop_build_state as state
from scripts.build import prepare_frontend as prep


def _make_workspace(tmp_path: Path, *, with_bins: bool = True, with_dist: bool = False) -> Path:
    frontend = tmp_path / "src/frontend"
    (frontend / "src").mkdir(parents=True)
    (frontend / "src/App.tsx").write_text("export default 1\n", encoding="utf-8")
    (frontend / "package.json").write_text('{"name":"frontend"}\n', encoding="utf-8")
    (frontend / "package-lock.json").write_text('{"lockfileVersion":3}\n', encoding="utf-8")
    (tmp_path / ".node-version").write_text("24.22.1\n", encoding="ascii")
    bin_dir = frontend / "node_modules/.bin"
    bin_dir.mkdir(parents=True)
    if with_bins:
        names = ("vite.cmd", "tsc.cmd") if sys.platform == "win32" else ("vite", "tsc")
        for name in names:
            (bin_dir / name).write_text("ok\n", encoding="ascii")
    if with_dist:
        out_dir, _ = prep.default_target_paths("desktop", tmp_path)
        (out_dir / "assets").mkdir(parents=True)
        (out_dir / "index.html").write_text("<html></html>", encoding="utf-8")
        (out_dir / "assets/app.js").write_text("ok", encoding="utf-8")
    return frontend


def _make_fake_subprocess(on_npm=None, *, node_ver: str = "v24.22.1", npm_ver: str = "11.0.0"):
    def fake_run(cmd, *args, **kwargs):
        if cmd[0] == "node" and cmd[1:] == ["--version"]:
            return SimpleNamespace(returncode=0, stdout=f"{node_ver}\n", stderr="")
        if cmd[0] in {"npm", "npm.cmd"} and cmd[1:] == ["--version"]:
            return SimpleNamespace(returncode=0, stdout=f"{npm_ver}\n", stderr="")
        if on_npm is not None:
            return on_npm(cmd)
        raise AssertionError(f"Unexpected subprocess call: {cmd}")

    return fake_run


def _create_output(out_dir: Path) -> None:
    (out_dir / "assets").mkdir(parents=True, exist_ok=True)
    (out_dir / "index.html").write_text("<html></html>", encoding="utf-8")
    (out_dir / "assets/index.js").write_text("bundle", encoding="utf-8")


def test_source_change_skips_npm_ci_and_rebuilds_only(monkeypatch, tmp_path: Path) -> None:
    frontend = _make_workspace(tmp_path)
    calls: list[list[str]] = []

    def on_npm(cmd):
        calls.append(list(cmd))
        if cmd[1] == "ci":
            return SimpleNamespace(returncode=0, stdout="added", stderr="")
        if cmd[1] == "run" and cmd[2] == "build":
            out_idx = cmd.index("--outDir") + 1
            _create_output(Path(cmd[out_idx]))
            return SimpleNamespace(returncode=0, stdout="built", stderr="")
        raise AssertionError(f"Unexpected command: {cmd}")

    monkeypatch.setattr(prep.subprocess, "run", _make_fake_subprocess(on_npm))

    # First run installs deps and builds.
    out = prep.build_frontend(target="desktop", root=tmp_path)
    assert out == tmp_path / "installer/build/frontend_dist"
    assert [c[1] for c in calls] == ["ci", "run"]

    # Unchanged run skips both npm ci and build.
    calls.clear()
    prep.build_frontend(target="desktop", root=tmp_path)
    assert calls == []

    # Ordinary React/TS source change skips npm ci and runs build only.
    (frontend / "src/App.tsx").write_text("export default 2\n", encoding="utf-8")
    prep.build_frontend(target="desktop", root=tmp_path)
    assert [c[1] for c in calls] == ["run"]


def test_dependency_change_and_missing_binaries_trigger_npm_ci(monkeypatch, tmp_path: Path) -> None:
    frontend = _make_workspace(tmp_path)
    calls: list[list[str]] = []

    def on_npm(cmd):
        calls.append(list(cmd))
        if cmd[1] == "ci":
            names = ("vite.cmd", "tsc.cmd") if sys.platform == "win32" else ("vite", "tsc")
            for name in names:
                (frontend / "node_modules/.bin" / name).write_text("repaired", encoding="ascii")
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        raise AssertionError(f"Unexpected command: {cmd}")

    monkeypatch.setattr(prep.subprocess, "run", _make_fake_subprocess(on_npm))

    assert prep.ensure_dependencies(root=tmp_path) is True
    assert prep.ensure_dependencies(root=tmp_path) is False

    # Missing tsc triggers repair even with matching stamp.
    tsc_name = "tsc.cmd" if sys.platform == "win32" else "tsc"
    (frontend / "node_modules/.bin" / tsc_name).unlink()
    assert prep.ensure_dependencies(root=tmp_path) is True

    # Lockfile change triggers reinstall.
    (frontend / "package-lock.json").write_text('{"lockfileVersion":3,"x":1}\n', encoding="utf-8")
    assert prep.ensure_dependencies(root=tmp_path) is True
    assert len(calls) == 3


def test_failed_npm_ci_aborts_before_compilation(monkeypatch, tmp_path: Path) -> None:
    _make_workspace(tmp_path)
    calls: list[list[str]] = []

    def on_npm(cmd):
        calls.append(list(cmd))
        return SimpleNamespace(returncode=1, stdout="", stderr="npm ERR! network failure")

    monkeypatch.setattr(prep.subprocess, "run", _make_fake_subprocess(on_npm))

    with pytest.raises(RuntimeError, match="Aborting before frontend compilation"):
        prep.build_frontend(target="desktop", root=tmp_path)
    assert len(calls) == 1
    assert calls[0][1] == "ci"


def test_transient_file_lock_retries_then_succeeds(monkeypatch, tmp_path: Path) -> None:
    _make_workspace(tmp_path)
    attempts = 0
    sleeps: list[float] = []

    def on_npm(cmd):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return SimpleNamespace(returncode=1, stdout="", stderr="npm ERR! code EPERM: unlink rolldown.win32.node")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(prep.subprocess, "run", _make_fake_subprocess(on_npm))
    monkeypatch.setattr(prep.time, "sleep", lambda delay: sleeps.append(delay))

    assert prep.ensure_dependencies(root=tmp_path, retry_delays=(0.1, 0.2)) is True
    assert attempts == 2
    assert sleeps == [0.1]


def test_persistent_file_lock_reports_actionable_diagnostics(monkeypatch, tmp_path: Path) -> None:
    _make_workspace(tmp_path)
    attempts = 0

    def on_npm(cmd):
        nonlocal attempts
        attempts += 1
        return SimpleNamespace(returncode=1, stdout="", stderr="EBUSY: resource busy or locked")

    monkeypatch.setattr(prep.subprocess, "run", _make_fake_subprocess(on_npm))
    monkeypatch.setattr(prep.time, "sleep", lambda _delay: None)

    with pytest.raises(RuntimeError, match="locked file.*No unrelated Node.js processes were terminated"):
        prep.ensure_dependencies(root=tmp_path, retry_delays=(0.01, 0.01))
    assert attempts == 3


def test_concurrent_build_lock_blocks_and_times_out(tmp_path: Path) -> None:
    lock_path = tmp_path / ".tools/frontend-build.lock"
    entered = threading.Event()
    release = threading.Event()

    def holder() -> None:
        with prep.frontend_lock(lock_path, timeout_seconds=5.0):
            entered.set()
            release.wait(timeout=5.0)

    thread = threading.Thread(target=holder)
    thread.start()
    try:
        assert entered.wait(timeout=2.0)
        with pytest.raises(TimeoutError, match="Waiting|Timed out"):
            with prep.frontend_lock(lock_path, timeout_seconds=0.3):
                raise AssertionError("Should not acquire held lock")
        release.set()
        thread.join(timeout=2.0)
        # Lock is immediately acquirable after release.
        start = time.monotonic()
        with prep.frontend_lock(lock_path, timeout_seconds=1.0):
            assert time.monotonic() - start < 1.0
    finally:
        release.set()
        thread.join(timeout=2.0)


def test_target_outputs_and_fingerprints_are_isolated(monkeypatch, tmp_path: Path) -> None:
    _make_workspace(tmp_path)
    monkeypatch.setattr(state.subprocess, "run", _make_fake_subprocess())
    desktop_out, desktop_state = prep.default_target_paths("desktop", tmp_path)
    web_out, web_state = prep.default_target_paths("web", tmp_path)
    browser_out, browser_state = prep.default_target_paths("browser", tmp_path)

    assert len({desktop_out, web_out, browser_out}) == 3
    assert len({desktop_state, web_state, browser_state}) == 3

    fps = {
        state.frontend_build_fingerprint("desktop", root=tmp_path),
        state.frontend_build_fingerprint("web", root=tmp_path),
        state.frontend_build_fingerprint("browser", root=tmp_path, build_id="abc123"),
    }
    assert len(fps) == 3
