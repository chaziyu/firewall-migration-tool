from __future__ import annotations

import json
from pathlib import Path
from urllib.error import HTTPError, URLError

import pytest

from fwmigrate.analysis.maintenance.cve_reference import (
    CVE_MONITOR_MANIFEST_URL,
    CVE_MONITOR_BASE_URL,
    VENDOR_CVE_MAPPINGS,
    build_release_index_url,
    validate_and_normalize_index,
    validate_manifest,
)
from fwmigrate.infrastructure.cache.cve_cache import (
    clear_cve_cache,
    configure_persistent_cve_cache,
    get_cve_reference_dataset,
)
from fwmigrate.web import create_app

RELEASE_A = "a" * 64
RELEASE_B = "b" * 64


def _manifest(release: str = RELEASE_A, *, schema: int = 1, index_bytes: int = 2048) -> bytes:
    return json.dumps({
        "schemaVersion": schema,
        "release": release,
        "generatedAt": "2026-12-23T11:24:49Z",
        "indexBytes": index_bytes,
        "cveCount": 3,
    }).encode("utf-8")


def _index(release: str = RELEASE_A, records: list[dict] | None = None, *, schema: int = 2) -> bytes:
    return json.dumps({
        "schemaVersion": schema,
        "release": release,
        "generatedAt": "2026-12-23T11:24:49Z",
        "coverageStart": "2026-08-25T00:00:00Z",
        "records": records if records is not None else [
            {
                "id": "CVE-2026-10002",
                "vendorId": "palo-alto",
                "title": "PAN-OS second issue",
                "cvePublished": "2026-12-20T10:00:00Z",
                "cvss": None,
                "listing": {"product": {"label": "PAN-OS"}},
                "references": ["javascript:alert(1)", "http://insecure.example.com"],
            },
            {
                "id": "CVE-2026-10001",
                "vendorId": "palo-alto",
                "title": "PAN-OS critical issue",
                "cvePublished": "2026-12-20T10:00:00Z",
                "cvss": 9.8,
                "listing": {"product": {"label": "PAN-OS"}, "advisory": "PAN-SA-2026-0001"},
                "references": ["https://security.paloaltonetworks.com/CVE-2026-10001"],
            },
            {
                "id": "CVE-2026-10003",
                "vendorId": "fortinet",
                "title": "FortiOS issue",
                "cvePublished": "2026-12-10T00:00:00Z",
                "change": {"kind": "updated", "at": "2026-12-22T09:00:00Z"},
                "cvss": 7.5,
                "listing": {"product": {"label": "FortiOS 7.4"}},
                "references": [],
            },
        ],
    }).encode("utf-8")


@pytest.fixture(autouse=True)
def _reset_cache():
    clear_cve_cache()
    configure_persistent_cve_cache(None)
    yield
    clear_cve_cache()
    configure_persistent_cve_cache(None)


def test_manifest_and_index_validation():
    assert CVE_MONITOR_BASE_URL == "https://security-cve-monitor.23120943.workers.dev"
    assert CVE_MONITOR_MANIFEST_URL == "https://security-cve-api.23120943.workers.dev/manifest.json"
    assert build_release_index_url(RELEASE_A) == "https://security-cve-api.23120943.workers.dev/releases/" + RELEASE_A + "/index.json"
    for invalid in ("smoke-release", "A" * 64, "a" * 63, "../escape"):
        with pytest.raises(ValueError):
            build_release_index_url(invalid)
    assert set(VENDOR_CVE_MAPPINGS) == {"fortigate", "palo_alto", "juniper_srx", "checkpoint", "cisco_asa", "cisco_ftd"}
    with pytest.raises(ValueError):
        validate_manifest({"schemaVersion": 99, "release": RELEASE_A})
    with pytest.raises(ValueError):
        validate_manifest({"schemaVersion": 1, "release": "../escape"})
    with pytest.raises(ValueError):
        validate_manifest({"schemaVersion": 1, "release": RELEASE_A, "indexBytes": 100 * 1024 * 1024})
    with pytest.raises(ValueError):
        validate_and_normalize_index(json.loads(_index(RELEASE_B)), RELEASE_A)
    with pytest.raises(ValueError):
        validate_and_normalize_index(json.loads(_index(RELEASE_A, schema=9)), RELEASE_A)

    normalized = validate_and_normalize_index(json.loads(_index(RELEASE_A)), RELEASE_A)
    # Sorted by activityAt/cvePublished desc, then CVSS desc (None last), then CVE ID asc
    assert [r["id"] for r in normalized["records"]] == ["CVE-2026-10003", "CVE-2026-10001", "CVE-2026-10002"]
    by_id = {r["id"]: r for r in normalized["records"]}
    assert by_id["CVE-2026-10001"]["advisoryUrl"] == "https://security.paloaltonetworks.com/CVE-2026-10001"
    # Unsafe references dropped; falls back to CVE.org
    assert by_id["CVE-2026-10002"]["references"] == []
    assert by_id["CVE-2026-10002"]["advisoryUrl"] == "https://www.cve.org/CVERecord?id=CVE-2026-10002"


def test_cache_uses_immutable_release_url_and_skips_unchanged_index(tmp_path: Path):
    configure_persistent_cve_cache(tmp_path)
    calls: list[str] = []
    manifest_bytes = _manifest(RELEASE_A)
    index_bytes = _index(RELEASE_A)

    def fetcher(url: str, timeout: float, max_bytes: int) -> bytes:
        calls.append(url)
        if url == CVE_MONITOR_MANIFEST_URL:
            return manifest_bytes
        if url == build_release_index_url(RELEASE_A):
            return index_bytes
        raise AssertionError(f"Unexpected URL: {url}")

    first = get_cve_reference_dataset(fetcher=fetcher)
    assert first["status"] == "fresh"
    assert calls == [CVE_MONITOR_MANIFEST_URL, build_release_index_url(RELEASE_A)]

    # Within freshness window: no network calls at all.
    second = get_cve_reference_dataset(fetcher=fetcher)
    assert second["status"] == "cached"
    assert len(calls) == 2

    # Force refresh with unchanged release: manifest checked, index NOT re-downloaded.
    third = get_cve_reference_dataset(force_refresh=True, fetcher=fetcher)
    assert third["status"] == "cached"
    assert calls == [CVE_MONITOR_MANIFEST_URL, build_release_index_url(RELEASE_A), CVE_MONITOR_MANIFEST_URL]

    # New release: manifest checked, new immutable index downloaded.
    manifest_bytes = _manifest(RELEASE_B)
    index_bytes = _index(RELEASE_B)

    def fetcher_b(url: str, timeout: float, max_bytes: int) -> bytes:
        calls.append(url)
        if url == CVE_MONITOR_MANIFEST_URL:
            return manifest_bytes
        if url == build_release_index_url(RELEASE_B):
            return index_bytes
        raise AssertionError(f"Unexpected URL: {url}")

    fourth = get_cve_reference_dataset(force_refresh=True, fetcher=fetcher_b)
    assert fourth["status"] == "fresh"
    assert fourth["release"] == RELEASE_B
    assert calls[-2:] == [CVE_MONITOR_MANIFEST_URL, build_release_index_url(RELEASE_B)]


def test_release_disappears_retries_manifest_once():
    calls = []

    def fetcher(url, timeout, max_bytes):
        calls.append(url)
        if url == CVE_MONITOR_MANIFEST_URL:
            return _manifest(RELEASE_A if len(calls) == 1 else RELEASE_B)
        if url == build_release_index_url(RELEASE_A):
            raise HTTPError(url, 404, "missing", {}, None)
        assert url == build_release_index_url(RELEASE_B)
        return _index(RELEASE_B)

    result = get_cve_reference_dataset(fetcher=fetcher)
    assert result["status"] == "fresh"
    assert result["release"] == RELEASE_B
    assert calls == [CVE_MONITOR_MANIFEST_URL, build_release_index_url(RELEASE_A),
                     CVE_MONITOR_MANIFEST_URL, build_release_index_url(RELEASE_B)]


def test_missing_release_retry_is_bounded_and_preserves_cache():
    def good_fetcher(url, timeout, max_bytes):
        return _manifest() if url == CVE_MONITOR_MANIFEST_URL else _index()

    assert get_cve_reference_dataset(fetcher=good_fetcher)["status"] == "fresh"
    calls = []

    def missing_fetcher(url, timeout, max_bytes):
        calls.append(url)
        if url == CVE_MONITOR_MANIFEST_URL:
            return _manifest(RELEASE_B)
        raise HTTPError(url, 404, "missing", {}, None)

    result = get_cve_reference_dataset(force_refresh=True, fetcher=missing_fetcher)
    assert result["status"] == "stale"
    assert result["release"] == RELEASE_A
    assert calls == [CVE_MONITOR_MANIFEST_URL, build_release_index_url(RELEASE_B)] * 2
    assert get_cve_reference_dataset(fetcher=missing_fetcher)["status"] == "stale"
    assert len(calls) == 4


def test_offline_and_malformed_preserve_last_known_good_cache(tmp_path: Path):
    configure_persistent_cve_cache(tmp_path)

    def good_fetcher(url: str, timeout: float, max_bytes: int) -> bytes:
        return _manifest(RELEASE_A) if url == CVE_MONITOR_MANIFEST_URL else _index(RELEASE_A)

    assert get_cve_reference_dataset(fetcher=good_fetcher)["status"] == "fresh"
    clear_cve_cache()  # Force reload from persistent cache file.

    def failing_fetcher(url: str, timeout: float, max_bytes: int) -> bytes:
        raise URLError("offline")

    stale = get_cve_reference_dataset(fetcher=failing_fetcher)
    assert stale["status"] == "stale"
    assert stale["stale"] is True
    assert stale["release"] == RELEASE_A
    assert len(stale["records"]) == 3

    def malformed_fetcher(url: str, timeout: float, max_bytes: int) -> bytes:
        return b"{not-json"

    still_stale = get_cve_reference_dataset(force_refresh=True, fetcher=malformed_fetcher)
    assert still_stale["status"] == "stale"
    assert still_stale["release"] == RELEASE_A
    assert len(still_stale["records"]) == 3


def test_unavailable_when_no_network_or_cache():
    def failing_fetcher(url: str, timeout: float, max_bytes: int) -> bytes:
        raise URLError("offline")

    result = get_cve_reference_dataset(fetcher=failing_fetcher)
    assert result["status"] == "unavailable"
    assert result["records"] == []
    assert result["stale"] is False


def test_reference_cves_endpoint_uses_di_fetcher(tmp_path: Path):
    calls: list[str] = []

    def fake_fetcher(url: str, timeout: float, max_bytes: int) -> bytes:
        calls.append(url)
        return _manifest(RELEASE_A) if url == CVE_MONITOR_MANIFEST_URL else _index(RELEASE_A)

    app = create_app({
        "TESTING": True,
        "WEB_MODE": "local",
        "CVE_CACHE_DIR": str(tmp_path),
        "CVE_REFERENCE_FETCHER": fake_fetcher,
    })
    # App startup must NOT make any network requests.
    assert calls == []

    client = app.test_client()
    response = client.get("/api/reference/cves")
    assert response.status_code == 200
    body = response.get_json()
    assert body["status"] == "fresh"
    assert body["release"] == RELEASE_A
    assert len(body["records"]) == 3
    assert calls == [CVE_MONITOR_MANIFEST_URL, build_release_index_url(RELEASE_A)]
