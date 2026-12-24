import io
import time

from fwmigrate.web import create_app
from tests.support.analysis import make_zip_bytes


def test_network_session_ownership_validation_and_cleanup(tmp_path):
    app = create_app({"TESTING": True, "WEB_MODE": "local", "TSF_SESSIONS_DIR": str(tmp_path)})
    owner, other = app.test_client(), app.test_client()
    archive = make_zip_bytes({"tmp/cli/techsupport.txt": b"> show high-availability all\nLocal Information:\nState: active\n"})
    upload = owner.post("/api/tsf/upload", data={"file": (io.BytesIO(archive), "synthetic.zip")})
    assert upload.status_code == 202
    deadline = time.monotonic() + 10
    sid = ""
    while time.monotonic() < deadline:
        progress = owner.get(f"/api/tsf/progress/{upload.json['job_id']}").json
        if progress["status"] == "done":
            sid = progress["session_id"]
            break
        time.sleep(0.02)
    assert sid
    payload = {"session_id": sid, "kind": "ha"}
    result = owner.post("/api/tsf/network/investigate", json=payload)
    assert result.status_code == 200 and result.json["rows"][0]["Value"] == "active"
    assert other.post("/api/tsf/network/investigate", json=payload).status_code == 403
    assert owner.post("/api/tsf/network/investigate", json={**payload, "kind": "invalid"}).status_code == 400
    assert owner.post("/api/tsf/network/investigate", json=[]).status_code == 400
    assert owner.delete(f"/api/tsf/session/{sid}").status_code == 200
    assert owner.post("/api/tsf/network/investigate", json=payload).status_code == 404
    assert not list(tmp_path.iterdir())
