import io
import json
import zipfile

from fwmigrate.collection.cisco_ftd import CiscoFTDCollector
from fwmigrate.collection.cisco_ftd.fdm.transport import FDM_NATIVE_EXPORT_FORMAT
from fwmigrate.collection.snapshot import make_snapshot, parse_snapshot, sanitize_source


class _Resp:
    def __init__(self, data=None, status=200, content=b""):
        self._data = data
        self.status_code = status
        self.content = content
        self.is_redirect = False
        self.headers = {}

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


def test_fdm_end_to_end_collect_sanitize_and_snapshot_roundtrip():
    buf = io.BytesIO()
    native_records = [
        {"type": "metadata", "exportType": "FULL_EXPORT", "softwareVersion": "7.6.0", "apiVersion": "v7", "hardwareModel": "FPR-1010"},
        {"type": "networkobject", "id": "obj-1", "name": "WebServer", "value": "203.0.113.10"},
        {"type": "accessrule", "id": "rule-1", "name": "Allow-Web", "action": "PERMIT"},
        {"type": "s2svpn", "id": "vpn-1", "preSharedKey": "super-secret-psk", "password": "secret-user-pw"},
    ]
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("full_config.json", json.dumps(native_records))
    zip_bytes = buf.getvalue()

    class _FDMSession:
        def __init__(self):
            self.headers = {}
            self._fdm_options = {}
            self.verify = True
            self.closed = False

        def post(self, url, **_kwargs):
            if url.endswith("/fdm/token"):
                return _Resp({"access_token": "tok-1", "refresh_token": "ref-1"})
            if url.endswith("/action/configexport"):
                return _Resp({"scheduleUuid": "sched-1"})
            raise AssertionError(f"Unexpected POST {url}")

        def get(self, url, **_kwargs):
            if url.endswith("/api/fdm/api/versions"):
                return _Resp({"supportedVersions": ["v6", "v7"]})
            if url.endswith("/operational/systeminfo/default"):
                return _Resp({"softwareVersion": "7.6.0", "hardwareModel": "FPR-1010", "hostname": "ftd-branch"})
            if url.endswith("/jobs/configexportstatus"):
                return _Resp({"items": [{"id": "job-1", "scheduleUuid": "sched-1", "status": "COMPLETED"}]})
            if url.endswith("/action/downloadconfigfile/job-1"):
                return _Resp(content=zip_bytes)
            raise AssertionError(f"Unexpected GET {url}")

        def close(self):
            self.closed = True

    collector = CiscoFTDCollector(session_factory=_FDMSession)
    opts = collector.validate_options({
        "management_mode": "fdm",
        "host": "ftd.example",
        "port": 443,
        "username": "admin",
        "password": "secret-login-pw",
        "deployed_objects_only": True,
        "poll_interval_seconds": 0.01,
    })
    source = collector.collect(opts)
    payload = json.loads(source.source_text)

    assert payload["format"] == FDM_NATIVE_EXPORT_FORMAT
    assert payload["metadata"]["management_mode"] == "fdm"
    assert payload["metadata"]["deployed_objects_only"] is True
    assert len(payload["records"]) == 3
    assert "super-secret-psk" not in source.source_text
    assert "secret-user-pw" not in source.source_text
    assert "secret-login-pw" not in source.source_text
    assert "tok-1" not in source.source_text

    snapshot = make_snapshot(source)
    restored = parse_snapshot(json.dumps(snapshot).encode())
    assert restored.metadata["management_mode"] == "fdm"
    sanitized_again = json.loads(sanitize_source("cisco_ftd", restored.source_text))
    assert sanitized_again["format"] == FDM_NATIVE_EXPORT_FORMAT
