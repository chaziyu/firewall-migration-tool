"""Tests for the desktop launcher pywebview bridge."""

from __future__ import annotations

import base64
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from fwmigrate.web_support.chat_service import chat_store
from scripts import desktop_launcher
from scripts.desktop_launcher import DesktopApi


class _FakeWindow:
    def __init__(self, dialog_result: object = None) -> None:
        self.resized: list[tuple[int, int]] = []
        self.maximized_calls = 0
        self.restored_calls = 0
        self.dialog_calls: list[dict[str, object]] = []
        self._dialog_result = dialog_result

    def resize(self, width: int, height: int) -> None:
        self.resized.append((width, height))

    def maximize(self) -> None:
        self.maximized_calls += 1

    def restore(self) -> None:
        self.restored_calls += 1

    def create_file_dialog(
        self,
        dialog_type: int,
        *,
        directory: str = "",
        allow_multiple: bool = False,
        save_filename: str = "",
        file_types: tuple[str, ...] = (),
    ) -> object:
        self.dialog_calls.append(
            {
                "dialog_type": dialog_type,
                "directory": directory,
                "allow_multiple": allow_multiple,
                "save_filename": save_filename,
                "file_types": file_types,
            }
        )
        return self._dialog_result


def _fake_webview() -> SimpleNamespace:
    return SimpleNamespace(FileDialog=SimpleNamespace(OPEN=10, SAVE=30), OPEN_DIALOG=10, SAVE_DIALOG=30)


def test_desktop_api_save_file_appends_xlsx_when_missing(tmp_path: Path) -> None:
    chosen_without_ext = tmp_path / "my-report"
    window = _FakeWindow(dialog_result=[str(chosen_without_ext)])
    api = DesktopApi(_fake_webview())
    api.attach_window(window)

    payload = b"PK\x03\x04fake-xlsx-bytes"
    encoded = base64.b64encode(payload).decode("ascii")
    result = api.save_file("fortigate-source-report.xlsx", encoded)

    expected_path = tmp_path / "my-report.xlsx"
    assert result["saved"] is True
    assert result["cancelled"] is False
    assert result["filename"] == "my-report.xlsx"
    assert Path(str(result["path"])) == expected_path
    assert expected_path.read_bytes() == payload
    assert window.dialog_calls[0]["save_filename"] == "fortigate-source-report.xlsx"
    assert window.dialog_calls[0]["file_types"] == ("Excel Workbook (*.xlsx)", "All files (*.*)")


def test_desktop_api_save_file_cancelled(tmp_path: Path) -> None:
    window = _FakeWindow(dialog_result=None)
    api = DesktopApi(_fake_webview())
    api.attach_window(window)

    result = api.save_file("fortigate-source-report.xlsx", base64.b64encode(b"abc").decode("ascii"))
    assert result == {"saved": False, "cancelled": True}
    assert list(tmp_path.iterdir()) == []


def test_desktop_api_open_file_remembers_last_folder(tmp_path: Path) -> None:
    prefs_file = tmp_path / "prefs" / "desktop_prefs.json"
    configs_dir = tmp_path / "configs"
    configs_dir.mkdir()
    sample_file = configs_dir / "fw.conf"
    sample_file.write_bytes(b"config system global\nend\n")

    window = _FakeWindow(dialog_result=[str(sample_file)])
    api = DesktopApi(_fake_webview(), prefs_path=prefs_file)
    api.attach_window(window)

    first = api.open_file(".conf,.cfg")
    assert first["selected"] is True
    assert first["cancelled"] is False
    assert first["filename"] == "fw.conf"
    assert base64.b64decode(str(first["content_base64"])) == b"config system global\nend\n"
    assert window.dialog_calls[0]["dialog_type"] == 10
    assert window.dialog_calls[0]["directory"] == ""
    assert window.dialog_calls[0]["allow_multiple"] is False
    assert window.dialog_calls[0]["file_types"] == ("Configuration Files (*.conf;*.cfg)", "All files (*.*)")

    second = api.open_file(".xml")
    assert second["selected"] is True
    assert window.dialog_calls[1]["directory"] == str(configs_dir)
    assert window.dialog_calls[1]["file_types"] == ("Configuration Files (*.xml)", "All files (*.*)")


def test_desktop_api_open_file_falls_back_if_saved_dir_missing(tmp_path: Path) -> None:
    prefs_file = tmp_path / "desktop_prefs.json"
    deleted_dir = tmp_path / "deleted-folder"
    deleted_dir.mkdir()
    sample_file = deleted_dir / "running.xml"
    sample_file.write_bytes(b"<config/>")

    window = _FakeWindow(dialog_result=[str(sample_file)])
    api = DesktopApi(_fake_webview(), prefs_path=prefs_file)
    api.attach_window(window)
    assert api.open_file(".xml")["selected"] is True

    sample_file.unlink()
    deleted_dir.rmdir()

    cancel_window = _FakeWindow(dialog_result=None)
    api.attach_window(cancel_window)
    cancelled = api.open_file("")
    assert cancelled == {"selected": False, "cancelled": True}
    assert cancel_window.dialog_calls[0]["directory"] == ""
    assert cancel_window.dialog_calls[0]["file_types"] == ("All files (*.*)",)


def test_desktop_api_open_file_cancel_does_not_overwrite_saved_dir(tmp_path: Path) -> None:
    prefs_file = tmp_path / "desktop_prefs.json"
    configs_dir = tmp_path / "configs"
    configs_dir.mkdir()
    sample_file = configs_dir / "fw.conf"
    sample_file.write_bytes(b"data")

    api = DesktopApi(_fake_webview(), prefs_path=prefs_file)
    api.attach_window(_FakeWindow(dialog_result=[str(sample_file)]))
    assert api.open_file(".conf")["selected"] is True

    cancel_window = _FakeWindow(dialog_result=None)
    api.attach_window(cancel_window)
    assert api.open_file(".conf") == {"selected": False, "cancelled": True}
    assert desktop_launcher._load_last_upload_dir(prefs_file) == str(configs_dir)


class _FakeEvent:
    def __init__(self) -> None:
        self.handlers: list[object] = []

    def __iadd__(self, handler: object) -> _FakeEvent:
        self.handlers.append(handler)
        return self

    def emit(self, *args: object) -> None:
        for handler in self.handlers:
            handler(*args)  # type: ignore[operator]


@pytest.mark.parametrize("with_events", [True, False])
def test_desktop_launcher_uses_private_mode_and_clears_chat_store(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, with_events: bool
) -> None:
    create_calls: list[dict[str, object]] = []
    start_calls: list[dict[str, object]] = []
    shutdown_calls: list[bool] = []

    class _FakeServer:
        def serve_forever(self) -> None:
            return None

        def shutdown(self) -> None:
            shutdown_calls.append(True)

    def _fake_start_backend() -> tuple[threading.Event, dict[str, object]]:
        ready = threading.Event()
        ready.set()
        return ready, {"server": _FakeServer(), "url": "http://127.0.0.1:5000/"}

    def _create_window(*_args: object, **kwargs: object) -> object:
        create_calls.append(kwargs)
        if with_events:
            return SimpleNamespace(events=SimpleNamespace(shown=_FakeEvent()))
        return SimpleNamespace()

    def _start(*_args: object, **kwargs: object) -> None:
        start_calls.append(kwargs)

    fake_webview = SimpleNamespace(
        settings={},
        screens=[],
        create_window=_create_window,
        start=_start,
    )

    chat_store.clear_all()
    sess, _ = chat_store.get_or_create(None)
    sess.gemini_api_key = "synthetic-key"
    assert chat_store.get(sess.session_id) is not None

    monkeypatch.setenv("FWMIGRATE_WEB_MODE", "local")
    monkeypatch.setenv("FWMIGRATE_FRONTEND_DIST_DIR", str(desktop_launcher._resolve_frontend_dist()))
    monkeypatch.setitem(sys.modules, "webview", fake_webview)
    monkeypatch.setattr(desktop_launcher, "_start_backend_async", _fake_start_backend)
    monkeypatch.setattr(desktop_launcher, "_window_state_path", lambda: tmp_path / "window_state.json")

    try:
        assert desktop_launcher.main([]) == 0
        assert len(create_calls) == 1
        assert create_calls[0]["text_select"] is True
        assert len(start_calls) == 1
        assert start_calls[0]["private_mode"] is True
        if not with_events:
            assert start_calls[0]["func"] is desktop_launcher._close_splash
        assert shutdown_calls == [True]
        assert chat_store.get(sess.session_id) is None
    finally:
        chat_store.clear_all()


def test_compute_window_geometry_scales_for_high_dpi_and_uses_center_screen(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scale = 130 / 96.0
    monkeypatch.setattr(desktop_launcher, "_get_primary_dpi_scale", lambda _screen: scale)
    fake_webview = SimpleNamespace(
        screens=[SimpleNamespace(x=0, y=0, width=1920, height=1080, scale=1.0)]
    )

    geometry = desktop_launcher._compute_window_geometry(fake_webview)

    assert "x" not in geometry
    assert "y" not in geometry
    assert "screen" not in geometry
    assert geometry["width"] * scale <= 1920
    assert geometry["height"] * scale <= 1080
    assert geometry["min_size"] == (min(800, geometry["width"]), min(600, geometry["height"]))


def test_compute_window_geometry_at_96_dpi(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(desktop_launcher, "_get_primary_dpi_scale", lambda _screen: 1.0)
    fake_webview = SimpleNamespace(
        screens=[SimpleNamespace(x=0, y=0, width=1920, height=1080, scale=1.0)]
    )

    geometry = desktop_launcher._compute_window_geometry(fake_webview)

    assert geometry == {
        "width": 1440,
        "height": 900,
        "min_size": (800, 600),
    }


def test_window_state_round_trip_and_invalid_files(tmp_path: Path) -> None:
    state_file = tmp_path / "nested" / "window_state.json"
    assert desktop_launcher._load_window_state(state_file) == {}

    desktop_launcher._save_window_state({"maximized": True, "width": 1320, "height": 840}, state_file)
    assert desktop_launcher._load_window_state(state_file) == {
        "maximized": True,
        "width": 1320,
        "height": 840,
    }

    state_file.write_text("{not-valid-json", encoding="utf-8")
    assert desktop_launcher._load_window_state(state_file) == {}


def test_compute_window_geometry_restores_maximized_and_clamps_saved_size(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(desktop_launcher, "_get_primary_dpi_scale", lambda _screen: 130 / 96.0)
    fake_webview = SimpleNamespace(
        screens=[SimpleNamespace(x=0, y=0, width=1920, height=1080, scale=1.0)]
    )

    geometry = desktop_launcher._compute_window_geometry(
        fake_webview,
        saved_state={"maximized": True, "width": 2400, "height": 1500},
    )

    assert geometry["maximized"] is True
    assert geometry["width"] == 1418
    assert geometry["height"] == 798


def test_desktop_launcher_restores_and_saves_window_state_events(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    state_file = tmp_path / "window_state.json"
    desktop_launcher._save_window_state({"maximized": True, "width": 1100, "height": 700}, state_file)

    create_calls: list[dict[str, object]] = []
    window_events = SimpleNamespace(
        shown=_FakeEvent(),
        maximized=_FakeEvent(),
        minimized=_FakeEvent(),
        restored=_FakeEvent(),
        resized=_FakeEvent(),
        closing=_FakeEvent(),
    )

    class _FakeServer:
        def serve_forever(self) -> None:
            return None

        def shutdown(self) -> None:
            return None

    def _fake_start_backend() -> tuple[threading.Event, dict[str, object]]:
        ready = threading.Event()
        ready.set()
        return ready, {"server": _FakeServer(), "url": "http://127.0.0.1:5000/"}

    def _create_window(*_args: object, **kwargs: object) -> object:
        create_calls.append(kwargs)
        return SimpleNamespace(events=window_events)

    def _start(*_args: object, **_kwargs: object) -> None:
        window_events.restored.emit()
        window_events.resized.emit(1024, 720)
        window_events.maximized.emit()
        window_events.resized.emit(1920, 1080)
        window_events.closing.emit()

    fake_webview = SimpleNamespace(settings={}, screens=[], create_window=_create_window, start=_start)

    monkeypatch.setenv("FWMIGRATE_WEB_MODE", "local")
    monkeypatch.setenv("FWMIGRATE_FRONTEND_DIST_DIR", str(desktop_launcher._resolve_frontend_dist()))
    monkeypatch.setitem(sys.modules, "webview", fake_webview)
    monkeypatch.setattr(desktop_launcher, "_start_backend_async", _fake_start_backend)
    monkeypatch.setattr(desktop_launcher, "_window_state_path", lambda: state_file)

    assert desktop_launcher.main([]) == 0
    assert create_calls[0]["maximized"] is True
    assert create_calls[0]["width"] == 1100
    assert create_calls[0]["height"] == 700
    assert desktop_launcher._load_window_state(state_file) == {
        "maximized": True,
        "width": 1024,
        "height": 720,
    }


def test_close_splash_closes_and_clears_active_splash_idempotently(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    close_calls = 0

    class _FakeSplash:
        def close(self) -> None:
            nonlocal close_calls
            close_calls += 1

    monkeypatch.setattr(desktop_launcher, "_active_splash", _FakeSplash())
    desktop_launcher._close_splash()
    desktop_launcher._close_splash()
    assert close_calls == 1
    assert desktop_launcher._active_splash is None


def test_main_starts_and_closes_native_splash_around_startup(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    events_log: list[str] = []

    class _FakeServer:
        def serve_forever(self) -> None:
            return None

        def shutdown(self) -> None:
            events_log.append("shutdown")

    def _fake_start_splash() -> None:
        events_log.append("splash_start")

    def _fake_close_splash() -> None:
        events_log.append("splash_close")

    def _fake_start_backend() -> tuple[threading.Event, dict[str, object]]:
        events_log.append("backend_start")
        ready = threading.Event()
        ready.set()
        return ready, {"server": _FakeServer(), "url": "http://127.0.0.1:5000/"}

    def _failing_start_backend() -> tuple[threading.Event, dict[str, object]]:
        events_log.append("backend_fail")
        ready = threading.Event()
        ready.set()
        return ready, {"error": RuntimeError("boom")}

    window_events = SimpleNamespace(shown=_FakeEvent())
    fake_webview = SimpleNamespace(
        settings={},
        screens=[],
        create_window=lambda *_a, **_k: SimpleNamespace(events=window_events),
        start=lambda *_a, **_k: window_events.shown.emit(),
    )

    monkeypatch.setenv("FWMIGRATE_WEB_MODE", "local")
    monkeypatch.setenv("FWMIGRATE_FRONTEND_DIST_DIR", str(desktop_launcher._resolve_frontend_dist()))
    monkeypatch.setitem(sys.modules, "webview", fake_webview)
    monkeypatch.setattr(desktop_launcher, "_enable_dpi_awareness", lambda: events_log.append("dpi_init"))
    monkeypatch.setattr(desktop_launcher, "_start_native_splash", _fake_start_splash)
    monkeypatch.setattr(desktop_launcher, "_close_splash", _fake_close_splash)
    monkeypatch.setattr(desktop_launcher, "_start_backend_async", _fake_start_backend)
    monkeypatch.setattr(desktop_launcher, "_window_state_path", lambda: tmp_path / "window_state.json")

    assert desktop_launcher.main([]) == 0
    assert events_log[:3] == ["dpi_init", "splash_start", "backend_start"]
    assert "splash_close" in events_log

    events_log.clear()
    monkeypatch.setattr(desktop_launcher, "_start_backend_async", _failing_start_backend)
    with pytest.raises(RuntimeError, match="boom"):
        desktop_launcher.main([])
    assert events_log == ["dpi_init", "splash_start", "backend_fail", "splash_close"]


def test_resolve_splash_image_finds_source_and_compiled_assets(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    resolved = desktop_launcher._resolve_splash_image()
    assert resolved is not None
    assert resolved.name == "splash.png"
    assert resolved.is_file()

    compiled_dir = tmp_path / "app"
    compiled_assets = compiled_dir / "assets"
    compiled_assets.mkdir(parents=True)
    compiled_splash = compiled_assets / "splash.png"
    compiled_splash.write_bytes(b"png")
    fake_exe = compiled_dir / "FirewallMigrationTool.exe"
    fake_exe.write_bytes(b"exe")

    monkeypatch.setattr(sys, "executable", str(fake_exe))
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.delattr(sys, "_MEIPASS", raising=False)

    assert desktop_launcher._resolve_splash_image() == compiled_splash.resolve()


def test_native_splash_accepts_image_path(tmp_path: Path) -> None:
    img = tmp_path / "splash.png"
    img.write_bytes(b"png")
    splash = desktop_launcher._NativeSplash(image_path=img)
    assert splash._image_path == img


def test_lazy_flask_wsgi_serves_static_before_flask_ready_and_delegates_api(tmp_path: Path) -> None:
    import threading

    dist_dir = tmp_path / "dist"
    assets_dir = dist_dir / "assets"
    assets_dir.mkdir(parents=True)
    (dist_dir / "index.html").write_text("<html>ok</html>", encoding="utf-8")
    (assets_dir / "app.js").write_text("console.log(1)", encoding="utf-8")

    flask_ready = threading.Event()
    called_paths: list[str] = []

    def fake_flask(environ: dict[str, object], start_response: object) -> list[bytes]:
        called_paths.append(str(environ["PATH_INFO"]))
        body = b'{"ok":true}'
        start_response("200 OK", [("Content-Type", "application/json"), ("Content-Length", str(len(body)))])  # type: ignore[operator]
        return [body]

    wsgi = desktop_launcher._LazyFlaskWSGI(dist_dir, flask_ready, {"app": fake_flask})

    def call(method: str, path: str) -> tuple[str, dict[str, str], bytes]:
        captured: dict[str, object] = {}

        def start_response(status: str, headers: list[tuple[str, str]]) -> None:
            captured["status"] = status
            captured["headers"] = {k.lower(): v for k, v in headers}

        body = b"".join(wsgi({"REQUEST_METHOD": method, "PATH_INFO": path}, start_response))
        return str(captured["status"]), captured["headers"], body  # type: ignore[return-value]

    status, headers, body = call("GET", "/")
    assert status == "200 OK"
    assert "text/html" in headers["content-type"]
    assert body == b"<html>ok</html>"

    status, headers, body = call("GET", "/assets/app.js")
    assert status == "200 OK"
    assert "javascript" in headers["content-type"]
    assert body == b"console.log(1)"
    assert called_paths == []

    flask_ready.set()
    status, headers, body = call("GET", "/api/health")
    assert status == "200 OK"
    assert body == b'{"ok":true}'
    assert called_paths == ["/api/health"]
