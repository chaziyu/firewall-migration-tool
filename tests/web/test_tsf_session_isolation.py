"""TSF session isolation and bounded concurrent archive jobs."""

import io
import threading
import zipfile

from fwmigrate.web import create_app


def _make_tsf_zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("opt/pancfg/running-config.xml", "<config></config>\n")
    return buf.getvalue()


def test_tsf_session_ownership_and_concurrency_limit(monkeypatch, tmp_path):
    cfg = {"TESTING": True, "WEB_MODE": "local", "MAX_CONCURRENT_TSF_JOBS": 1}
    cfg["TSF_SESSIONS_DIR"] = str(tmp_path / "tsf_sessions")
    app = create_app(cfg)

    client_a = app.test_client()
    client_b = app.test_client()
    zip_bytes = _make_tsf_zip_bytes()

    # Block background extraction briefly so we can verify MAX_CONCURRENT_TSF_JOBS=1.
    gate = threading.Event()
    started = threading.Event()

    def slow_extract(*args, **kwargs):
        started.set()
        gate.wait(timeout=5)
        raise RuntimeError("synthetic-stop")

    monkeypatch.setattr("fwmigrate.tsf.extractor.validate_and_extract", slow_extract)

    resp_a = client_a.post(
        "/api/tsf/upload",
        base_url="http://127.0.0.1:5000",
        data={"file": (io.BytesIO(zip_bytes), "techsupport.zip")},
    )
    assert resp_a.status_code == 202
    job_id = resp_a.json["job_id"]
    assert started.wait(timeout=3)

    # Second concurrent TSF upload is rejected with 429 tsf_busy.
    resp_b = client_b.post(
        "/api/tsf/upload",
        base_url="http://127.0.0.1:5000",
        data={"file": (io.BytesIO(zip_bytes), "techsupport2.zip")},
    )
    assert resp_b.status_code == 429
    assert resp_b.json["error_code"] == "tsf_busy"

    # Client B cannot inspect Client A's TSF job.
    cross_prog = client_b.get(
        f"/api/tsf/progress/{job_id}",
        base_url="http://127.0.0.1:5000",
    )
    assert cross_prog.status_code == 403

    # Client A can inspect its own TSF job.
    own_prog = client_a.get(
        f"/api/tsf/progress/{job_id}",
        base_url="http://127.0.0.1:5000",
    )
    assert own_prog.status_code == 200

    gate.set()
