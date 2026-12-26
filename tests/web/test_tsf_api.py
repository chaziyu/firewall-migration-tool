import io
import time
import zipfile
from pathlib import Path

from fwmigrate.web import create_app


def _make_tsf_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_capabilities_exposes_tsf_limits():
    from fwmigrate.collection.snapshot import MAX_BYTES
    from fwmigrate.web_support.request_source import _max_source_bytes

    public_app = create_app({"TESTING": True, "WEB_MODE": "public"})
    public_client = public_app.test_client()
    pub_caps = public_client.get("/api/capabilities").json
    assert pub_caps["tsf_enabled"] is True
    assert pub_caps["tsf_max_zip_mb"] == 100
    assert pub_caps["max_upload_mb"] == 50
    assert public_app.config["MAX_SOURCE_BYTES"] == MAX_BYTES

    local_app = create_app({"TESTING": True, "WEB_MODE": "local"})
    local_client = local_app.test_client()
    loc_caps = local_client.get("/api/capabilities").json
    assert loc_caps["tsf_enabled"] is True
    assert loc_caps["tsf_max_zip_mb"] == 500
    assert loc_caps["max_upload_mb"] == 500
    assert local_app.config["MAX_SOURCE_BYTES"] == 500 * 1024 * 1024
    assert local_app.config["MAX_CONTENT_LENGTH"] >= 500 * 1024 * 1024
    with local_app.app_context():
        assert _max_source_bytes() == 500 * 1024 * 1024


def test_tsf_api_end_to_end_lifecycle(tmp_path: Path):
    app = create_app({
        "TESTING": True,
        "WEB_MODE": "local",
        "TSF_SESSIONS_DIR": str(tmp_path),
    })
    client = app.test_client()

    lines = "\n".join(
        f"line {i}: tunnel 192.0.2.10 down" if i == 510 else f"line {i}: ok"
        for i in range(1, 520)
    )
    zip_bytes = _make_tsf_zip({
        "var/log/pan/mp-log.log": lines.encode("utf-8"),
        "opt/pancfg/running-config.xml": b"<config><hostname>PA-VM</hostname></config>",
        "var/log/raw.png": b"\x89PNG\r\n\x1a\n",
    })

    upload_resp = client.post(
        "/api/tsf/upload",
        data={"file": (io.BytesIO(zip_bytes), "techsupport.zip")},
        content_type="multipart/form-data",
    )
    assert upload_resp.status_code == 202
    job_id = upload_resp.json["job_id"]

    session_id = ""
    deadline = time.time() + 5.0
    while time.time() < deadline:
        prog = client.get(f"/api/tsf/progress/{job_id}").json
        if prog["status"] == "done":
            session_id = prog["session_id"]
            assert prog["total_files"] == 3
            break
        assert prog["status"] != "error", prog
        time.sleep(0.02)
    assert session_id

    # Wait for content index completion
    deadline = time.time() + 5.0
    while time.time() < deadline:
        status = client.get(f"/api/tsf/status?session_id={session_id}").json
        if status["content_ready"]:
            break
        time.sleep(0.02)
    assert status["content_ready"] is True
    assert status["total_files"] == 3

    tree = client.get(f"/api/tsf/tree?session_id={session_id}&path=").json
    assert tree["dirs"] == ["opt", "var"]

    fn_search = client.get(f"/api/tsf/search?session_id={session_id}&mode=filename&q=running-config").json
    assert fn_search["results"][0]["rel_path"] == "opt/pancfg/running-config.xml"

    content_search = client.get(f"/api/tsf/search?session_id={session_id}&mode=content&q=192.0.2.10").json
    assert len(content_search["results"]) == 1
    assert content_search["results"][0]["line_number"] == 510

    file_view = client.get(
        f"/api/tsf/file?session_id={session_id}&path=var/log/pan/mp-log.log&jump_line=510"
    ).json
    assert file_view["success"] is True
    assert file_view["page"] == 1
    assert file_view["total_pages"] == 2
    assert any(ln == 510 for ln, _ in file_view["lines"])

    bin_view = client.get(f"/api/tsf/file?session_id={session_id}&path=var/log/raw.png").json
    assert bin_view["success"] is False
    assert bin_view["is_binary"] is True

    dl = client.get(f"/api/tsf/download?session_id={session_id}&path=opt/pancfg/running-config.xml")
    assert dl.status_code == 200
    assert b"<hostname>PA-VM</hostname>" in dl.data
    dl.close()

    deleted = client.delete(f"/api/tsf/session/{session_id}")
    assert deleted.status_code == 200
    assert client.get(f"/api/tsf/status?session_id={session_id}").status_code == 404


def test_tsf_upload_validation_and_invalid_session(tmp_path: Path):
    client = create_app({
        "TESTING": True,
        "WEB_MODE": "local",
        "TSF_SESSIONS_DIR": str(tmp_path),
    }).test_client()

    non_zip = client.post(
        "/api/tsf/upload",
        data={"file": (io.BytesIO(b"hello"), "config.xml")},
        content_type="multipart/form-data",
    )
    assert non_zip.status_code == 400

    assert client.get("/api/tsf/status?session_id=../bad").status_code == 400
    assert client.get("/api/tsf/progress/invalid").status_code == 400
    assert client.get("/api/tsf/progress/" + ("0" * 32)).status_code == 404


def test_tsf_api_accepts_tgz_archive(tmp_path: Path):
    import tarfile

    app = create_app({
        "TESTING": True,
        "WEB_MODE": "local",
        "TSF_SESSIONS_DIR": str(tmp_path),
    })
    client = app.test_client()

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in (
            ("./opt/pancfg/running-config.xml", b"<config><hostname>PA-TGZ</hostname></config>"),
            ("./var/log/pan/mp-log.log", b"line1\nline2: tgz tunnel ok\n"),
        ):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))

    up = client.post(
        "/api/tsf/upload",
        data={"file": (io.BytesIO(buf.getvalue()), "techsupport.tgz")},
        content_type="multipart/form-data",
    )
    assert up.status_code == 202
    job_id = up.json["job_id"]

    deadline = time.time() + 10.0
    prog = {}
    while time.time() < deadline:
        prog = client.get(f"/api/tsf/progress/{job_id}").json
        if prog["status"] in ("done", "error"):
            break
        time.sleep(0.05)

    assert prog["status"] == "done", prog
    session_id = prog["session_id"]

    tree = client.get(f"/api/tsf/tree?session_id={session_id}&path=").json
    assert tree["success"] is True
    assert tree["dirs"] == ["opt", "var"]

    file_view = client.get(
        f"/api/tsf/file?session_id={session_id}&path=var/log/pan/mp-log.log"
    ).json
    assert file_view["success"] is True
    assert any("tgz tunnel ok" in text for _, text in file_view["lines"])

    deleted = client.delete(f"/api/tsf/session/{session_id}")
    assert deleted.status_code == 200


def test_browser_mounted_tsf_preserves_comparison_and_uses_shared_budget(tmp_path, monkeypatch):
    import threading

    from fwmigrate.web_api import tsf as routes

    monkeypatch.setattr(routes, "BROWSER_TSF_EXTRACT_BYTES", 100)
    app = create_app({
        "TESTING": True, "BROWSER_RUNTIME": True, "WEB_MODE": "public",
        "TSF_SESSIONS_DIR": str(tmp_path / "sessions"), "TSF_MAX_ZIP_MB": 500,
    })
    client = app.test_client()

    def no_threads(*args, **kwargs):
        raise AssertionError("Browser TSF processing must not start an OS thread")

    monkeypatch.setattr(threading.Thread, "start", no_threads)

    def upload(name, size):
        path = tmp_path / name
        payload = _make_tsf_zip({"mp-log/test.log": b"x" * size})
        path.write_bytes(payload)
        response = client.post("/api/tsf/upload", environ_overrides={
            "fwmigrate.browser_mount": str(path),
            "fwmigrate.browser_form": {"filename": name},
        })
        assert path.read_bytes() == payload
        assert response.status_code == 202, response.json
        return client.get("/api/tsf/progress/" + response.json["job_id"]).json

    try:
        first = upload("first.zip", 40)
        assert first["status"] == "done", first
        over = upload("too-large.zip", 70)
        assert over["status"] == "error", over
        second = upload("second.zip", 40)
        assert second["status"] == "done", second
        for job in (first, second):
            sid = job["session_id"]
            assert client.get("/api/tsf/files?session_id=" + sid).json["files"] == ["mp-log/test.log"]
            index = app.extensions["tsf_session_manager"].require_index(sid)
            assert index.parallel_search is False
            assert index.storage is not None and index.storage.cached_bytes == 0
            view = client.get("/api/tsf/file", query_string={"session_id": sid, "path": "mp-log/test.log"}).json
            assert view["success"] and view["lines"] == [[1, "x" * 40]]
        assert app.extensions["tsf_session_manager"].retained_bytes() == 80
        assert client.delete("/api/tsf/session/" + first["session_id"]).status_code == 200
        assert app.extensions["tsf_session_manager"].retained_bytes() == 40
    finally:
        app.extensions["tsf_cleanup_all"]()

def test_browser_tsf_services_deferred_until_first_tsf_request(tmp_path):
    app = create_app({"TESTING": True, "WEB_MODE": "public", "BROWSER_RUNTIME": True,
                      "TSF_SESSIONS_DIR": str(tmp_path)})
    client = app.test_client()
    assert client.get("/api/capabilities").json["tsf_enabled"] is True
    assert "tsf_session_manager" not in app.extensions
    assert client.post("/api/tsf/upload").status_code == 400
    sessions = app.extensions["tsf_session_manager"]
    assert client.post("/api/tsf/upload").status_code == 400
    assert app.extensions["tsf_session_manager"] is sessions
    app.extensions["tsf_cleanup_all"]()
