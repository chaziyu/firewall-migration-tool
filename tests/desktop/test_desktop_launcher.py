"""Tests for the desktop launcher pywebview bridge."""

from __future__ import annotations

import base64
import io
import json
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from fwmigrate.web_support.chat_service import chat_store
from scripts import desktop_launcher
from scripts import desktop_server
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


def test_native_readiness_waits_for_readable_index_and_cancels(tmp_path: Path) -> None:
    index = tmp_path / "index.html"
    stop = threading.Event()
    threading.Timer(0.05, lambda: index.write_text("<html/>", encoding="utf-8")).start()
    assert desktop_server._wait_for_frontend_index(index, stop, timeout=1.0)
    assert not desktop_server._wait_for_frontend_index(tmp_path / "missing.html", stop, timeout=0.05)

    stop.set()
    assert not desktop_server._wait_for_frontend_index(tmp_path / "later.html", stop, timeout=1.0)


def _fake_webview() -> SimpleNamespace:
    return SimpleNamespace(FileDialog=SimpleNamespace(OPEN=10, SAVE=30), OPEN_DIALOG=10, SAVE_DIALOG=30)


def test_desktop_api_save_file_appends_xlsx_when_missing(tmp_path: Path) -> None:
    chosen_without_ext = tmp_path / "my-report"
    window = _FakeWindow(dialog_result=[str(chosen_without_ext)])
    api = DesktopApi(_fake_webview(), prefs_path=tmp_path / "prefs.json")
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
    api = DesktopApi(_fake_webview(), prefs_path=tmp_path / "prefs.json")
    api.attach_window(window)

    result = api.save_file("fortigate-source-report.xlsx", base64.b64encode(b"abc").decode("ascii"))
    assert result == {"saved": False, "cancelled": True}
    assert list(tmp_path.iterdir()) == []


def test_desktop_api_saves_one_time_binary_transfer_atomically(tmp_path: Path) -> None:
    store = desktop_launcher._DesktopTransferStore()
    payload = b"PK\x03\x04streamed-xlsx"
    token = store.register_stream(io.BytesIO(payload), len(payload))
    target = tmp_path / "streamed.xlsx"
    api = DesktopApi(_fake_webview(), prefs_path=tmp_path / "prefs.json", transfer_store=store)
    api.attach_window(_FakeWindow(dialog_result=[str(target)]))

    result = api.save_transfer(token, "report.xlsx")

    assert result["saved"] is True
    assert target.read_bytes() == payload
    assert list(tmp_path.glob(".fwmigrate-*.tmp")) == []
    assert api.save_transfer(token, "report.xlsx")["saved"] is False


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
        assert create_calls[0]["zoomable"] is False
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
    (assets_dir / "app-deadbeef.js").write_text("console.log(2)", encoding="utf-8")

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
    assert headers["cache-control"] == "no-cache"

    status, headers, body = call("GET", "/assets/app-deadbeef.js")
    assert status == "200 OK"
    assert body == b"console.log(2)"
    assert headers["cache-control"] == "public, max-age=31536000, immutable"
    assert called_paths == []

    flask_ready.set()
    status, headers, body = call("GET", "/api/health")
    assert status == "200 OK"
    assert body == b'{"ok":true}'
    assert called_paths == ["/api/health"]


def test_lazy_flask_wsgi_bounds_api_wait_while_factory_is_starting(tmp_path: Path) -> None:
    wsgi = desktop_launcher._LazyFlaskWSGI(
        tmp_path,
        threading.Event(),
        {},
        startup_wait_timeout=0.01,
    )
    captured: dict[str, object] = {}

    def start_response(status: str, headers: list[tuple[str, str]]) -> None:
        captured["status"] = status
        captured["headers"] = {key.lower(): value for key, value in headers}

    body = b"".join(wsgi({"REQUEST_METHOD": "GET", "PATH_INFO": "/api/capabilities"}, start_response))
    assert captured["status"] == "503 Service Unavailable"
    assert captured["headers"]["cache-control"] == "no-store, private"  # type: ignore[index]
    assert captured["headers"]["retry-after"] == "1"  # type: ignore[index]
    assert body == b"Backend initialization is still in progress."


def test_desktop_open_file_supports_500mb_limit_and_streams_large_files(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert desktop_launcher.MAX_DESKTOP_OPEN_BYTES >= 500 * 1024 * 1024

    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()
    tsf_file = tmp_path / "pa-tsf.zip"
    payload = b"PK\x03\x04" + (b"x" * 64)
    tsf_file.write_bytes(payload)

    store = desktop_launcher._DesktopOpenFileStore()
    flask_ready = threading.Event()
    flask_ready.set()

    def unexpected_flask(_environ: dict[str, object], _start_response: object) -> list[bytes]:
        raise AssertionError("Flask should not handle /_desktop_open/ requests")

    wsgi = desktop_launcher._LazyFlaskWSGI(
        dist_dir,
        flask_ready,
        {"app": unexpected_flask},
        open_file_store=store,
    )

    monkeypatch.setattr(desktop_launcher, "MAX_DESKTOP_INLINE_OPEN_BYTES", 16)
    api = DesktopApi(_fake_webview(), prefs_path=tmp_path / "prefs.json", open_file_store=store)
    api.attach_window(_FakeWindow(dialog_result=[str(tsf_file)]))

    picked = api.open_file(".zip")
    assert picked["selected"] is True
    assert picked["cancelled"] is False
    assert picked["filename"] == "pa-tsf.zip"
    assert "content_base64" not in picked
    download_url = str(picked["download_url"])
    assert download_url.startswith("/_desktop_open/")

    def call(method: str, path: str) -> tuple[str, dict[str, str], bytes]:
        captured: dict[str, object] = {}

        def start_response(status: str, headers: list[tuple[str, str]]) -> None:
            captured["status"] = status
            captured["headers"] = {k.lower(): v for k, v in headers}

        body = b"".join(wsgi({"REQUEST_METHOD": method, "PATH_INFO": path}, start_response))
        return str(captured["status"]), captured["headers"], body  # type: ignore[return-value]

    status, headers, body = call("GET", download_url)
    assert status == "200 OK"
    assert headers["content-type"] == "application/octet-stream"
    assert headers["content-length"] == str(len(payload))
    assert body == payload

    # Token is one-time only.
    replay_status, _, _ = call("GET", download_url)
    assert replay_status == "404 Not Found"

    bad_status, _, _ = call("GET", "/_desktop_open/invalid-token")
    assert bad_status == "404 Not Found"


def test_desktop_open_file_rejects_files_exceeding_max_limit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    oversized = tmp_path / "too-large.zip"
    oversized.write_bytes(b"0" * 32)

    monkeypatch.setattr(desktop_launcher, "MAX_DESKTOP_OPEN_BYTES", 16)
    api = DesktopApi(_fake_webview(), prefs_path=tmp_path / "prefs.json")
    api.attach_window(_FakeWindow(dialog_result=[str(oversized)]))

    result = api.open_file(".zip")
    assert result["selected"] is False
    assert result["cancelled"] is False
    assert "desktop upload size limit" in str(result["error"])


def test_desktop_api_save_file_selects_typed_filters_and_remembers_last_dir(tmp_path: Path) -> None:
    prefs_file = tmp_path / "prefs.json"
    export_dir = tmp_path / "exports"
    export_dir.mkdir()

    cases = [
        ("report.csv", ("CSV File (*.csv)", "All files (*.*)")),
        ("cli_draft.txt", ("Text File (*.txt)", "All files (*.*)")),
        ("comparison.html", ("HTML Report (*.html)", "All files (*.*)")),
        ("sanitized.conf", ("Configuration File (*.conf)", "All files (*.*)")),
        ("bundle.zip", ("ZIP Archive (*.zip)", "All files (*.*)")),
    ]
    for filename, expected_filters in cases:
        chosen = export_dir / Path(filename).stem
        window = _FakeWindow(dialog_result=[str(chosen)])
        api = DesktopApi(_fake_webview(), prefs_path=prefs_file)
        api.attach_window(window)

        res = api.save_file(filename, base64.b64encode(b"payload").decode("ascii"))
        assert res["saved"] is True
        assert window.dialog_calls[0]["file_types"] == expected_filters
        assert Path(str(res["path"])).name == filename

    next_window = _FakeWindow(dialog_result=None)
    api2 = DesktopApi(_fake_webview(), prefs_path=prefs_file)
    api2.attach_window(next_window)
    assert api2.save_file("another.xlsx", base64.b64encode(b"x").decode("ascii"))["cancelled"] is True
    assert next_window.dialog_calls[0]["directory"] == str(export_dir)


def test_attach_edge_webview_hardening_locks_core_webview2_settings() -> None:
    before_show = _FakeEvent()
    loaded = _FakeEvent()
    core_ready = _FakeEvent()
    settings = SimpleNamespace(
        AreDefaultContextMenusEnabled=True,
        AreDevToolsEnabled=True,
        AreBrowserAcceleratorKeysEnabled=True,
        IsZoomControlEnabled=True,
        IsStatusBarEnabled=True,
        IsSwipeNavigationEnabled=True,
        IsPinchZoomEnabled=True,
        IsGeneralAutofillEnabled=True,
        IsPasswordAutosaveEnabled=True,
    )
    sender = SimpleNamespace(CoreWebView2=SimpleNamespace(Settings=settings))
    native_wv = SimpleNamespace(CoreWebView2InitializationCompleted=core_ready, CoreWebView2=None)
    window = SimpleNamespace(
        events=SimpleNamespace(before_show=before_show, loaded=loaded),
        native=SimpleNamespace(webview=native_wv),
    )

    desktop_launcher._attach_edge_webview_hardening(window)
    before_show.emit()
    core_ready.emit(sender, SimpleNamespace(IsSuccess=True))

    assert settings.AreDefaultContextMenusEnabled is False
    assert settings.AreDevToolsEnabled is False
    assert settings.AreBrowserAcceleratorKeysEnabled is False
    assert settings.IsZoomControlEnabled is False
    assert settings.IsStatusBarEnabled is False
    assert settings.IsSwipeNavigationEnabled is False
    assert settings.IsPinchZoomEnabled is False
    assert settings.IsGeneralAutofillEnabled is False
    assert settings.IsPasswordAutosaveEnabled is False


def test_resolve_frontend_dist_prefers_env_override(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    custom_dist = tmp_path / "custom_frontend"
    custom_dist.mkdir()
    monkeypatch.setenv("FWMIGRATE_FRONTEND_DIST_DIR", str(custom_dist))
    assert desktop_launcher._resolve_frontend_dist() == custom_dist


def test_lazy_wsgi_register_desktop_open_requires_token_and_streams(tmp_path: Path) -> None:
    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()
    sample = tmp_path / "large-tsf.zip"
    payload = b"PK\x03\x04desktop-register-stream"
    sample.write_bytes(payload)

    store = desktop_launcher._DesktopOpenFileStore()
    wsgi = desktop_launcher._LazyFlaskWSGI(
        dist_dir,
        threading.Event(),
        {},
        open_file_store=store,
        desktop_token="secret-desktop-token",
    )

    def call(
        method: str,
        path: str,
        *,
        body: bytes = b"",
        token: str | None = None,
    ) -> tuple[str, dict[str, str], bytes]:
        captured: dict[str, object] = {}

        def start_response(status: str, headers: list[tuple[str, str]]) -> None:
            captured["status"] = status
            captured["headers"] = {k.lower(): v for k, v in headers}

        environ: dict[str, object] = {
            "REQUEST_METHOD": method,
            "PATH_INFO": path,
            "CONTENT_LENGTH": str(len(body)),
            "wsgi.input": io.BytesIO(body),
        }
        if token is not None:
            environ["HTTP_X_DESKTOP_TOKEN"] = token
        resp = b"".join(wsgi(environ, start_response))
        return str(captured["status"]), captured["headers"], resp  # type: ignore[return-value]

    req_body = json.dumps({"path": str(sample)}).encode("utf-8")

    # Missing or wrong token must be rejected.
    status_missing, _, _ = call("POST", "/_desktop_open/register", body=req_body)
    assert status_missing == "403 Forbidden"
    status_wrong, _, _ = call("POST", "/_desktop_open/register", body=req_body, token="wrong")
    assert status_wrong == "403 Forbidden"

    # Missing file returns 404 even with valid token.
    missing_body = json.dumps({"path": str(tmp_path / "does-not-exist.zip")}).encode("utf-8")
    status_404, _, _ = call("POST", "/_desktop_open/register", body=missing_body, token="secret-desktop-token")
    assert status_404 == "404 Not Found"

    # Valid token registers and allows one-time GET download.
    status_ok, _, resp_body = call("POST", "/_desktop_open/register", body=req_body, token="secret-desktop-token")
    assert status_ok == "200 OK"
    issued = json.loads(resp_body.decode("utf-8"))
    tok = issued["token"]
    assert isinstance(tok, str) and tok

    get_status, _, get_body = call("GET", f"/_desktop_open/{tok}")
    assert get_status == "200 OK"
    assert get_body == payload

    replay_status, _, _ = call("GET", f"/_desktop_open/{tok}")
    assert replay_status == "404 Not Found"


def test_lazy_wsgi_registers_authenticated_bounded_one_time_export_stream(tmp_path: Path) -> None:
    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()
    store = desktop_launcher._DesktopTransferStore()
    flask_ready = threading.Event()
    flask_ready.set()
    wsgi = desktop_launcher._LazyFlaskWSGI(
        dist_dir,
        flask_ready,
        {},
        transfer_store=store,
        desktop_token="secret-desktop-token",
        require_desktop_token=True,
    )

    def call(
        method: str,
        path: str,
        *,
        body: bytes = b"",
        token: str | None = None,
        size: str | None = None,
        origin: str | None = "http://127.0.0.1:5050",
    ):
        captured: dict[str, object] = {}

        def start_response(status: str, headers: list[tuple[str, str]]) -> None:
            captured["status"] = status
            captured["headers"] = {key.lower(): value for key, value in headers}

        environ: dict[str, object] = {
            "REQUEST_METHOD": method,
            "PATH_INFO": path,
            "CONTENT_LENGTH": size if size is not None else str(len(body)),
            "HTTP_HOST": "127.0.0.1:5050",
            "wsgi.input": io.BytesIO(body),
        }
        if origin is not None:
            environ["HTTP_ORIGIN"] = origin
        if token is not None:
            environ["HTTP_X_DESKTOP_TOKEN"] = token
        response = b"".join(wsgi(environ, start_response))
        return str(captured["status"]), captured.get("headers", {}), response

    payload = b"PK\x03\x04" + (b"export" * 150_000)
    status_missing, _, _ = call("POST", "/_desktop_transfer/register", body=payload)
    assert status_missing == "403 Forbidden"
    status_origin, _, _ = call(
        "POST", "/_desktop_transfer/register", body=payload,
        token="secret-desktop-token", origin="https://untrusted.example",
    )
    assert status_origin == "403 Forbidden"
    status_large, _, _ = call(
        "POST", "/_desktop_transfer/register", body=b"",
        token="secret-desktop-token", size=str(desktop_launcher.MAX_DESKTOP_SAVE_BYTES + 1),
    )
    assert status_large == "413 Content Too Large"

    status, headers, response_body = call(
        "POST", "/_desktop_transfer/register", body=payload,
        token="secret-desktop-token",
    )
    assert status == "201 Created"
    assert headers["cache-control"] == "no-store"
    token = json.loads(response_body)["token"]
    stream_status, stream_headers, streamed = call(
        "GET", f"/_desktop_transfer/{token}", token="secret-desktop-token",
    )
    assert stream_status == "200 OK"
    assert stream_headers["content-type"] == "application/octet-stream"
    assert int(stream_headers["content-length"]) == len(payload)
    assert streamed == payload
    replay_status, _, _ = call("GET", f"/_desktop_transfer/{token}", token="secret-desktop-token")
    assert replay_status == "404 Not Found"


@pytest.mark.slow
@pytest.mark.integration
@pytest.mark.parametrize("browser_mode", [False, True])
@pytest.mark.parametrize("server_backend", ["wsgiref", "waitress"])
def test_desktop_server_emits_ready_and_serves_static_index(
    tmp_path: Path,
    browser_mode: bool,
    server_backend: str,
) -> None:
    import http.client
    import json
    import os
    import subprocess
    import urllib.error
    import urllib.parse
    import urllib.request

    dist_dir = tmp_path / "frontend_dist"
    dist_dir.mkdir()
    (dist_dir / "index.html").write_text("<html><body>desktop-ok</body></html>", encoding="utf-8")

    repo_root = Path(__file__).resolve().parents[2]
    env = os.environ.copy()
    env["FWMIGRATE_FRONTEND_DIST_DIR"] = str(dist_dir)
    env["FWMIGRATE_WEB_MODE"] = "local"
    env["FWMIGRATE_DESKTOP_HTTP_SERVER"] = server_backend
    env["FWMIGRATE_DESKTOP_HTTP_THREADS"] = "2"
    env["PYTHONPATH"] = str(repo_root / "src") + os.pathsep + str(repo_root)
    desktop_token = "a" * 64
    env["FWMIGRATE_DESKTOP_TOKEN"] = desktop_token
    args = [sys.executable, str(repo_root / "scripts" / "desktop_server.py"), "--port", "0", "--ready-stdout"]
    if browser_mode:
        env.pop("FWMIGRATE_DESKTOP_TOKEN")
        args.append("--browser-mode")

    proc = subprocess.Popen(
        args,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        cwd=str(repo_root),
    )
    try:
        assert proc.stdout is not None
        ready_line = proc.stdout.readline().strip()
        assert ready_line.startswith("READY http://127.0.0.1:")
        url = ready_line.split(" ", 1)[1]
        headers = {} if browser_mode else {"X-Desktop-Token": desktop_token}
        if not browser_mode:
            for path, method in (("", "GET"), ("api/update/install", "POST"), ("_desktop_open/register", "POST")):
                for supplied in ({}, {"X-Desktop-Token": "wrong"}, {"X-Desktop-Token": "\u00e9"}):
                    request = urllib.request.Request(url + path, headers=supplied, method=method)
                    with pytest.raises(urllib.error.HTTPError) as error:
                        urllib.request.urlopen(request, timeout=5)
                    assert error.value.code == 403
                    error.value.close()
        parsed = urllib.parse.urlsplit(url)
        class CountingHTTPConnection(http.client.HTTPConnection):
            connect_count = 0

            def connect(self) -> None:
                self.connect_count += 1
                super().connect()

        connection = CountingHTTPConnection(parsed.hostname, parsed.port, timeout=5)
        expected_http_version = 11 if server_backend == "waitress" else 10
        try:
            connection.request("GET", "/", headers=headers)
            static_response = connection.getresponse()
            assert static_response.status == 200
            assert static_response.version == expected_http_version
            assert "desktop-ok" in static_response.read().decode("utf-8")

            connection.request("GET", "/api/capabilities", headers=headers)
            capabilities_response = connection.getresponse()
            assert capabilities_response.status == 200
            assert capabilities_response.version == expected_http_version
            assert b"live_device_access" in capabilities_response.read()

            transfer_payload = bytes(index % 251 for index in range(2 * 1024 * 1024))
            origin = f"http://{parsed.netloc}"
            connection.request(
                "POST",
                "/_desktop_transfer/register",
                body=transfer_payload,
                headers={**headers, "Origin": origin, "Content-Type": "application/octet-stream"},
            )
            register_response = connection.getresponse()
            assert register_response.status == 201
            transfer_token = json.loads(register_response.read())["token"]

            connection.request("GET", f"/_desktop_transfer/{transfer_token}", headers=headers)
            transfer_response = connection.getresponse()
            assert transfer_response.status == 200
            assert transfer_response.read() == transfer_payload

            connection.request("GET", f"/_desktop_transfer/{transfer_token}", headers=headers)
            assert connection.getresponse().status == 404
            assert connection.connect_count == (1 if server_backend == "waitress" else 5)
        finally:
            connection.close()
    finally:
        if proc.stdin is not None:
            proc.stdin.close()
        proc.wait(timeout=10)

