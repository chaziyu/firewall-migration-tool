import io
from pathlib import Path
import time

from fwmigrate.web import create_app
from tests.support.analysis import SAMPLE_TSF_LOG as SAMPLE_LOG
from tests.support.analysis import SAMPLE_TSF_TECHSUPPORT as SAMPLE_TECHSUPPORT
from tests.support.analysis import make_zip_bytes as _make_tsf_zip


def test_tsf_extended_api_endpoints(tmp_path: Path):
    app = create_app({"TESTING": True, "WEB_MODE": "local", "TSF_SESSIONS_DIR": str(tmp_path)})
    client = app.test_client()

    zip_bytes = _make_tsf_zip({
        "techsupport.txt": (SAMPLE_TECHSUPPORT + "\n> show interface management\nIp address: 192.0.2.2\n").encode("utf-8"),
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
    assert health_resp["snapshots"][0]["Kind"] == "Management"
    assert health_resp["snapshots"][0]["Rows"][0]["Fields"]["Value"] == "192.0.2.2"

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
    filtered = client.post("/api/tsf/events/search", json={
        "session_id": session_id, "path_filter": "show_log_system", "query": "error,proposal",
        "levels": [], "from_ts": "2026-12-01T00:00",
    })
    assert filtered.status_code == 200
    assert filtered.json["events"] == []
    assert filtered.json["stats"]["stop_reason"] == "no_levels"
    invalid = client.post("/api/tsf/events/search", json={
        "session_id": session_id, "query": "error", "from_ts": "2026-02-30T00:00",
    })
    assert invalid.status_code == 400
    assert invalid.json["success"] is False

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


def test_tsf_log_window_and_session_ownership(tmp_path: Path):
    app = create_app({"TESTING": True, "WEB_MODE": "local", "TSF_SESSIONS_DIR": str(tmp_path)})
    owner, other = app.test_client(), app.test_client()
    header = f"{'Time':20}{'Severity':9}{'Subtype':26}Description"
    content = "\n".join([
        header,
        f"{'2026/12/04 12:00:00':20}{'high':9}{'general':26}state changed",
        f"{'2026/12/04 12:00:01':20}{'info':9}{'general':26}state changed",
    ])
    path = "tmp/cli/logs/show_log_system.txt"
    gp_path = "tmp/cli/logs/show_log_globalprotect.txt"
    gp_header = f"{'Time':20}{'Portal/Gateway':32}{'Status':16}{'Event':36}{'Region':10}{'Source':7}User"
    gp_content = "\n".join([gp_header, "2026/12/04 12:00:00  portal", " " * 20 + "continuation"])
    uploaded = owner.post("/api/tsf/upload", data={
        "file": (io.BytesIO(_make_tsf_zip({path: content.encode(), gp_path: gp_content.encode()})), "tsf.zip"),
    })
    assert uploaded.status_code == 202
    deadline = time.time() + 5
    sid = ""
    while time.time() < deadline:
        progress = owner.get(f"/api/tsf/progress/{uploaded.json['job_id']}").json
        if progress["status"] == "done":
            sid = progress["session_id"]
            break
        time.sleep(0.02)
    assert sid
    payload = {"session_id": sid, "rel_path": path, "start": "2026-12-04T12:00:00", "end": "2026-12-04T12:00:00"}
    result = owner.post("/api/tsf/logs/analyze", json=payload)
    assert result.status_code == 200
    assert result.json["total_rows"] == 1
    assert result.json["timeline_preview"][0]["Level"] == "high"
    assert result.json["coverage"]["outside_window"] == 1
    assert other.post("/api/tsf/logs/analyze", json=payload).status_code == 403
    assert other.get(f"/api/tsf/logs/rows?scan_id={result.json['scan_id']}").status_code == 403
    for endpoint, body in [
        ("/api/tsf/timeline", {"categories": ["GlobalProtect"]}),
        ("/api/tsf/scenario", {"kind": "globalprotect", "filters": {"user": "alice"}}),
    ]:
        assert owner.post(endpoint, json={"session_id": sid, **body}).status_code == 200
        assert other.post(endpoint, json={"session_id": sid, **body}).status_code == 403
    assert owner.get(f"/api/tsf/overview?session_id={sid}").status_code == 200
    assert other.get(f"/api/tsf/overview?session_id={sid}").status_code == 403
    assert owner.post("/api/tsf/scenario", json={"session_id": sid, "kind": "invalid"}).status_code == 400
    for endpoint in ("/api/tsf/timeline", "/api/tsf/scenario"):
        assert owner.post(endpoint, json=["invalid"]).status_code == 400
    assert owner.post("/api/tsf/logs/analyze", json={**payload, "start": "invalid"}).status_code == 400
    empty = owner.post("/api/tsf/logs/analyze", json={**payload, "start": "2027-01-01T00:00", "end": ""})
    assert empty.json["total_rows"] == 0 and empty.json["timeline_preview"] == []
    gp = owner.post("/api/tsf/logs/analyze", json={"session_id": sid, "rel_path": gp_path}).json
    assert gp["raw_preview"][0]["EndLine"] == 3
    raw = owner.get(f"/api/tsf/logs/rows?scan_id={gp['scan_id']}&view=raw").json
    assert (raw["rows"][0]["File"], raw["rows"][0]["Line"], raw["rows"][0]["EndLine"]) == (gp_path, 2, 3)
    owner.delete(f"/api/tsf/session/{sid}")
