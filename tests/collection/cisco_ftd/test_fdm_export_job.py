import pytest

from fwmigrate.collection.cisco_ftd.fdm.config_export import (
    device_export_guard,
    download_config_archive,
    poll_export_job,
    start_full_export,
)
from fwmigrate.collection.contracts import CollectionError


class _Resp:
    def __init__(self, data=None, status=200, content=b""):
        self._data = data
        self.status_code = status
        self.content = content

    def json(self):
        return self._data


def test_start_full_export_and_correlate_job_ignoring_stale_jobs():
    posts = []

    def fake_request(_session, _base, method, url, **kwargs):
        if method == "POST":
            posts.append((url, kwargs["json_body"]))
            return _Resp({"scheduleUuid": "sched-target"})
        if url.endswith("/jobs/configexportstatus"):
            return _Resp({"items": [
                {"id": "job-stale", "scheduleUuid": "sched-other", "status": "COMPLETED", "diskFileName": "other.zip"},
                {"id": "job-target", "scheduleUuid": "sched-target", "status": "IN_PROGRESS"},
            ]})
        if url.endswith("/jobs/configexportstatus/job-target"):
            return _Resp({"id": "job-target", "scheduleUuid": "sched-target", "status": "SUCCESS", "diskFileName": posts[0][1]["diskFileName"]})
        raise AssertionError(f"Unexpected URL: {url}")

    export = start_full_export(None, "https://ftd.example", "v7", deployed_objects_only=False, request_fn=fake_request)
    assert posts[0][1]["configExportType"] == "FULL_EXPORT"
    assert posts[0][1]["deployedObjectsOnly"] is False
    assert posts[0][1]["doNotEncrypt"] is False
    assert len(export["encryption_key"]) >= 16

    clock = iter([0.0, 1.0, 2.0])
    job = poll_export_job(
        None, "https://ftd.example", "v7", export["schedule_uuid"], export["disk_file_name"],
        timeout_seconds=10, poll_interval=0.1, request_fn=fake_request,
        sleep_fn=lambda _s: None, monotonic_fn=lambda: next(clock),
    )
    assert job["job_id"] == "job-target"
    assert job["status"] == "SUCCESS"


def test_poll_export_job_failure_and_timeout_and_concurrency_guard():
    def fail_request(_session, _base, _method, _url, **_kwargs):
        return _Resp({"items": [{"id": "j1", "scheduleUuid": "s1", "status": "FAILED", "statusMessage": "disk full"}]})

    with pytest.raises(CollectionError, match="FAILED.*disk full"):
        poll_export_job(None, "https://ftd.example", "v7", "s1", "f.zip", request_fn=fail_request, sleep_fn=lambda _s: None)

    def pending_request(_session, _base, _method, _url, **_kwargs):
        return _Resp({"items": [{"id": "j1", "scheduleUuid": "s1", "status": "IN_PROGRESS"}]})

    clock = iter([0.0, 5.0, 15.0])
    with pytest.raises(CollectionError, match="timed out"):
        poll_export_job(
            None, "https://ftd.example", "v7", "s1", "f.zip",
            timeout_seconds=10, poll_interval=0.1, request_fn=pending_request,
            sleep_fn=lambda _s: None, monotonic_fn=lambda: next(clock),
        )

    with device_export_guard("ftd.example", 443):
        with pytest.raises(CollectionError, match="already in progress"):
            with device_export_guard("ftd.example", 443):
                pass


def test_download_config_archive_validates_zip_signature_and_size(tmp_path):
    bad_file = tmp_path / "bad.zip"
    with pytest.raises(CollectionError, match="not a valid ZIP"):
        download_config_archive(
            None, "https://ftd.example", "v7", {"job_id": "j1", "disk_file_name": "a.zip"}, str(bad_file),
            request_fn=lambda *_a, **_k: _Resp(content=b"not-a-zip"),
        )

    oversized = tmp_path / "big.zip"
    with pytest.raises(CollectionError, match="size limit"):
        download_config_archive(
            None, "https://ftd.example", "v7", {"job_id": "j1", "disk_file_name": "a.zip"}, str(oversized),
            max_bytes=5, request_fn=lambda *_a, **_k: _Resp(content=b"PK\x03\x04123456"),
        )
