"""Web startup cache checks must not require Node for an unchanged bundle."""

from __future__ import annotations

import sys
from types import SimpleNamespace

from scripts.build import desktop_build_state as state


def make_workspace(monkeypatch, tmp_path):
    frontend = tmp_path / "src/frontend"
    (frontend / "src").mkdir(parents=True)
    (frontend / "dist/assets").mkdir(parents=True)
    (frontend / "node_modules").mkdir()
    (frontend / "src/App.tsx").write_text("export default 1", encoding="utf-8")
    (frontend / "dist/index.html").write_text("<html></html>", encoding="utf-8")
    (frontend / "dist/assets/index.js").write_text("bundle", encoding="utf-8")
    (frontend / "package.json").write_text("{}", encoding="utf-8")
    (frontend / "package-lock.json").write_text("{}", encoding="utf-8")
    (tmp_path / ".node-version").write_text("24.22.1", encoding="ascii")
    monkeypatch.setattr(state, "ROOT", tmp_path)
    monkeypatch.setattr(state, "FRONTEND", frontend)
    return frontend


def test_web_cache_skips_node_and_detects_source_changes(monkeypatch, tmp_path):
    frontend = make_workspace(monkeypatch, tmp_path)
    stamp = frontend / "dist/.web-build.fingerprint"

    def unexpected_subprocess(*args, **kwargs):
        raise AssertionError("Web freshness check must not launch Node or npm")

    monkeypatch.setattr(state.subprocess, "run", unexpected_subprocess)

    def invoke(action):
        monkeypatch.setattr(sys, "argv", ["desktop_build_state.py", action, "--state", str(stamp)])
        return state.main()

    assert invoke("web-check") == 1
    assert invoke("web-write") == 0
    assert invoke("web-check") == 0
    (frontend / "node_modules/generated.js").write_text("ignored", encoding="utf-8")
    (frontend / "STYLE_GUIDE.md").write_text("documentation", encoding="utf-8")
    assert invoke("web-check") == 0
    (frontend / "src/App.tsx").write_text("export default 2", encoding="utf-8")
    assert invoke("web-check") == 1
    assert invoke("web-write") == 0
    (frontend / "dist/assets/index.js").unlink()
    assert invoke("web-check") == 1
    assert invoke("web-write") == 1


def test_npm_dependency_fingerprint_tracks_lockfile(monkeypatch, tmp_path):
    frontend = make_workspace(monkeypatch, tmp_path)
    monkeypatch.setattr(state.subprocess, "run", lambda *args, **kwargs: SimpleNamespace(stdout="v24.22.1\n"))
    before = state.web_dependencies_fingerprint()
    (frontend / "src/App.tsx").write_text("export default 2", encoding="utf-8")
    assert state.web_dependencies_fingerprint() == before
    (frontend / "package-lock.json").write_text('{"lockfileVersion":3}', encoding="utf-8")
    assert state.web_dependencies_fingerprint() != before


def test_prepared_web_start_modes(monkeypatch, tmp_path):
    frontend = make_workspace(monkeypatch, tmp_path)
    monkeypatch.setattr(state.sys, "version_info", (3, 14))
    runtime = tmp_path / ".venv/web-runtime.fingerprint"
    runtime.parent.mkdir()
    runtime.write_text("runtime", encoding="ascii")
    stamp = frontend / "dist/.web-build.fingerprint"
    stamp.write_text(state.web_fingerprint(), encoding="ascii")
    monkeypatch.setattr(state, "web_runtime_fingerprint", lambda: "runtime")
    monkeypatch.setattr(state.importlib.util, "find_spec", lambda name: object())
    assert state.web_start_ready()
    assert state.web_start_ready(fast=True)
    (frontend / "src/App.tsx").write_text("changed", encoding="utf-8")
    assert not state.web_start_ready()
    assert state.web_start_ready(fast=True)
    (frontend / "dist/assets/index.js").unlink()
    assert not state.web_start_ready(fast=True)
