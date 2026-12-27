"""Exercise the real desktop middleware without a running launcher."""

import io
import threading
import time
import zipfile
from pathlib import Path

import pytest
from werkzeug.test import Client

from fwmigrate.infrastructure.artifact_storage import ArtifactStorageBudget, BoundedArtifactFile
from fwmigrate.web import create_app
from scripts.desktop_runtime.file_store import _DesktopTransferStore
from scripts.desktop_runtime.middleware import _LazyFlaskWSGI
from tests.support.analysis import SAMPLE_TSF_LOG, SAMPLE_TSF_TECHSUPPORT, make_zip_bytes
from tests.conversion.test_all_six_pairs_production import FIXTURES, FG_VALID_MAPPINGS

FIXTURE = FIXTURES / "fortigate/palo_alto_mvp.conf"


AUTH = {"X-Desktop-Token": "test"}
DIRECT = {**AUTH, "Origin": "http://localhost", "X-Desktop-Transfer": "1"}


class LoopbackClient(Client):
    """Simulate the peer address normally supplied by the desktop HTTP server."""

    def open(self, *args, **kwargs):
        kwargs["environ_overrides"] = {"REMOTE_ADDR": "127.0.0.1", **(kwargs.get("environ_overrides") or {})}
        return super().open(*args, **kwargs)


def desktop(app, store, tmp_path):
    ready = threading.Event()
    ready.set()
    return LoopbackClient(_LazyFlaskWSGI(tmp_path, ready, {"app": app}, transfer_store=store,
                                 desktop_token="test", require_desktop_token=True))


def test_generated_exports_use_one_time_desktop_stream(tmp_path):
    app = create_app({"TESTING": True, "EXPORT_ARTIFACT_SPOOL_THRESHOLD_BYTES": 64})
    store = _DesktopTransferStore()
    client = desktop(app, store, tmp_path)
    budget = app.extensions["artifact_storage_budget"]
    browser = app.test_client()
    preview = browser.post("/api/preview", data={
        "file": (io.BytesIO(FIXTURE.read_bytes()), FIXTURE.name),
    }).get_json()
    source = preview["source_evidence"]
    payload = {"source_vendor": "fortigate", "source": source}
    denied = client.post("/api/extract/excel", headers={**DIRECT, "Origin": "http://other.invalid"}, json=payload)
    assert denied.status_code == 403
    remote = client.post("/api/extract/excel", headers=AUTH, json=payload,
                         environ_overrides={"REMOTE_ADDR": "192.0.2.1"})
    assert remote.status_code == 403
    fallback = client.post("/api/extract/excel", headers=AUTH, json=payload)
    assert fallback.status_code == 200
    assert fallback.data.startswith(b"PK")
    fallback.close()
    assert budget.reserved_bytes == 0
    conversion = client.post("/api/conversion", headers=AUTH, json={
        "source": {"vendor": "fortigate", "source_text": FIXTURE.read_text(encoding="utf-8")},
        "pair": "fortigate_to_palo_alto", "scope": "full", "options": FG_VALID_MAPPINGS,
    }).get_json()
    export_url = f"/api/conversion/{conversion['conversion_id']}/export?revision=1&format=commands"
    fetch_headers = {**AUTH, "X-Desktop-Transfer": "1", "Sec-Fetch-Site": "same-origin"}
    direct = client.get(export_url, headers=fetch_headers)
    assert direct.status_code == 200
    token = direct.json["token"]
    direct.close()
    assert client.delete("/_desktop_transfer/" + token, headers=AUTH).status_code == 204
    denied = client.get(export_url, headers={**fetch_headers, "Origin": "http://other.invalid"})
    assert denied.status_code == 403

    for route, payload, ext in [
        ("/api/extract/excel", {"source_vendor": "fortigate", "source": source}, ".xlsx"),
        ("/api/source/pm-lookup/export", {"source_vendor": "fortigate", "source": source}, ".xlsx"),
        (f"/api/conversion/{conversion['conversion_id']}/export?revision=1&format=bundle", None, ".zip"),
    ]:
        response = client.get(route, headers=DIRECT) if payload is None else client.post(route, json=payload, headers=DIRECT)
        assert response.status_code == 200
        meta = response.json
        response.close()
        assert meta["filename"].endswith(ext)
        assert budget.reserved_bytes > 0
        assert not list(Path(store._temp_dir.name).iterdir())
        url = "/_desktop_transfer/" + meta["token"]
        assert client.get(url).status_code == 403
        download = client.get(url, headers=AUTH)
        assert int(download.headers["Content-Length"]) == meta["size"]
        assert budget.reserved_bytes > 0
        data = download.data
        assert len(data) == meta["size"]
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            assert archive.testzip() is None
            assert ("xl/workbook.xml" if ext == ".xlsx" else "conversion_report.json") in archive.namelist()
            if ext == ".zip":
                assert len(archive.namelist()) == 2
        assert budget.reserved_bytes == 0
        assert client.get(url, headers=AUTH).status_code == 404


def test_spool_ownership_and_integrity(tmp_path):
    store = _DesktopTransferStore()
    client = desktop(create_app({"TESTING": True}), store, tmp_path)
    budget = ArtifactStorageBudget(max_artifact_bytes=100, max_total_bytes=100)
    with pytest.raises(TypeError):
        store.register_artifact(tmp_path)
    for action in ("download", "cancel", "truncate", "expire"):
        if action == "expire":
            store._ttl_seconds = 0.05
        spool = BoundedArtifactFile(budget, spool_threshold_bytes=50)
        spool.write(b"exact bytes")
        token, size = store.register_artifact(spool)
        assert size == 11
        url = "/_desktop_transfer/" + token
        if action == "download":
            assert client.get(url, headers=AUTH).data == b"exact bytes"
        elif action == "cancel":
            assert client.delete(url, headers=AUTH).status_code == 204
        elif action == "truncate":
            with pytest.raises(io.UnsupportedOperation):
                spool.write(b"replacement")
            with pytest.raises(io.UnsupportedOperation):
                spool.truncate(3)
            with pytest.raises(ValueError):
                store.register_artifact(spool)
            # Simulate underlying storage corruption outside the sealed API.
            spool._spool.truncate(3)
        else:
            deadline = time.monotonic() + 3
            while budget.reserved_bytes and time.monotonic() < deadline:
                time.sleep(0.01)
            assert budget.reserved_bytes == 0
        assert client.get(url, headers=AUTH).status_code == 404
        assert spool.closed and budget.reserved_bytes == 0


def test_tsf_reports_keep_session_checks_and_release_storage(tmp_path):
    app = create_app({"TESTING": True, "WEB_MODE": "local", "TSF_SESSIONS_DIR": str(tmp_path)})
    store = _DesktopTransferStore()
    client = desktop(app, store, tmp_path)
    log_path = "var/log/pan/show_log_system.log"
    archive = make_zip_bytes({
        "techsupport.txt": SAMPLE_TSF_TECHSUPPORT.encode(),
        log_path: SAMPLE_TSF_LOG.encode(),
    })
    upload = client.post("/api/tsf/upload", headers=AUTH, data={"file": (io.BytesIO(archive), "tsf.zip")})
    assert upload.status_code == 202, upload.json
    job = upload.json["job_id"]
    deadline = time.monotonic() + 10
    while True:
        progress = client.get(f"/api/tsf/progress/{job}", headers=AUTH).json
        if progress["status"] == "done":
            break
        assert time.monotonic() < deadline
        time.sleep(0.02)
    session = progress["session_id"]
    analysis = client.post("/api/tsf/logs/analyze", headers=AUTH,
                           json={"session_id": session, "rel_path": log_path})
    for kind, payload in [("health", {"session_id": session}), ("logs", {"scan_id": analysis.json["scan_id"]})]:
        route = f"/api/tsf/{kind}/export"
        payload["format"] = "excel"
        other = desktop(app, store, tmp_path)
        assert other.post(route, headers=DIRECT, json=payload).status_code in (403, 404)
        response = client.post(route, headers=DIRECT, json=payload)
        meta = response.json
        response.close()
        assert app.extensions["artifact_storage_budget"].reserved_bytes > 0
        data = client.get("/_desktop_transfer/" + meta["token"], headers=AUTH).data
        assert len(data) == meta["size"]
        with zipfile.ZipFile(io.BytesIO(data)) as workbook:
            assert workbook.testzip() is None
        assert app.extensions["artifact_storage_budget"].reserved_bytes == 0


def test_interrupted_download_retains_budget_until_close(tmp_path):
    store = _DesktopTransferStore()
    client = desktop(create_app({"TESTING": True}), store, tmp_path)
    size = 1024 * 1024 + 1
    budget = ArtifactStorageBudget(max_artifact_bytes=size, max_total_bytes=size)
    spool = BoundedArtifactFile(budget, spool_threshold_bytes=1024)
    spool.write(b"x" * size)
    token, _ = store.register_artifact(spool)
    path = "/_desktop_transfer/" + token
    response = client.get(path, headers=AUTH, buffered=False)
    assert client.get(path, headers=AUTH).status_code == 404
    assert budget.reserved_bytes == size
    response.close()
    assert spool.closed and budget.reserved_bytes == 0
