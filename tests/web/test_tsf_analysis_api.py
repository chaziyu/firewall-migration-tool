import io
from pathlib import Path
import time
import zipfile

from fwmigrate.web import create_app
from tests.test_tsf_analysis import SAMPLE_LOG, SAMPLE_TECHSUPPORT


def _make_tsf_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_tsf_extended_api_endpoints(tmp_path: Path):
    app = create_app({"TESTING": True, "WEB_MODE": "local", "TSF_SESSIONS_DIR": str(tmp_path)})
    client = app.test_client()

    zip_bytes = _make_tsf_zip({
        "techsupport.txt": SAMPLE_TECHSUPPORT.encode("utf-8"),
        "var/log/pan/show_log_system.log": SAMPLE_LOG.encode("utf-8"),
    })
    up = client.post(
        "/api/tsf/upload",
        data={"file": (io.BytesIO(zip_bytes), "tsf.zip")},
        content_type="multipart/form-data",
    )
    assert up.status_code == 202
    job_id = up.json["job_id"]

    session_id = ""
    deadline = time.time() + 5.0
    while time.time() < deadline:
        prog = client.get(f"/api/tsf/progress/{job_id}").json
        if prog["status"] == "done":
            session_id = prog["session_id"]
            break
        time.sleep(0.02)
    assert session_id

    # In-file search
    fsearch = client.get(
        f"/api/tsf/file/search?session_id={session_id}&path=techsupport.txt&q=PA-820"
    ).json
    assert fsearch["success"] is True
    assert len(fsearch["matches"]) >= 1

    # Smart search
    ssearch = client.post(
        "/api/tsf/smart-search",
        json={"session_id": session_id, "query": "proposal, synchronized", "mode": "Any keyword"},
    ).json
    assert ssearch["success"] is True
    assert len(ssearch["matches"]) >= 2

    # Health + lifecycle + exports
    health_resp = client.get(f"/api/tsf/health?session_id={session_id}").json
    assert health_resp["success"] is True
    assert health_resp["scanned"] == 1
    assert health_resp["lifecycle"] is not None

    for fmt, prefix in [("excel", b"PK"), ("word", b"PK"), ("pdf", b"%PDF")]:
        exp = client.post(
            "/api/tsf/health/export",
            json={"session_id": session_id, "format": fmt, "customer": "TestSite"},
        )
        assert exp.status_code == 200
        assert exp.data[: len(prefix)] == prefix
        exp.close()

    # Events search (Evidence & TAC Bundle)
    ev = client.post(
        "/api/tsf/events/search",
        json={"session_id": session_id, "path_filter": "show_log_system", "query": "error,proposal"},
    ).json
    assert ev["success"] is True
    assert len(ev["events"]) >= 1

    # Log Analyzer on TSF file
    log_res = client.post(
        "/api/tsf/logs/analyze",
        json={"session_id": session_id, "rel_path": "var/log/pan/show_log_system.log"},
    ).json
    assert log_res["success"] is True
    assert log_res["total_rows"] == 8
    assert len(log_res["conversations"]) == 1
    scan_id = log_res["scan_id"]

    rows_resp = client.get(f"/api/tsf/logs/rows?scan_id={scan_id}&view=timeline&page=1").json
    assert rows_resp["success"] is True
    assert rows_resp["total_filtered"] == 8

    log_exp = client.post(
        "/api/tsf/logs/export",
        json={"scan_id": scan_id, "format": "excel", "customer": "TestSite"},
    )
    assert log_exp.status_code == 200
    assert log_exp.data[:2] == b"PK"
    log_exp.close()

    # Standalone log upload into Log Analyzer
    standalone = client.post(
        "/api/tsf/logs/analyze",
        data={"file": (io.BytesIO(SAMPLE_LOG.encode("utf-8")), "standalone.log")},
        content_type="multipart/form-data",
    ).json
    assert standalone["success"] is True
    assert standalone["total_rows"] == 8

    # Cleanup deletes session log scans too
    deleted = client.delete(f"/api/tsf/session/{session_id}")
    assert deleted.status_code == 200
    assert client.get(f"/api/tsf/logs/rows?scan_id={scan_id}").status_code == 404
