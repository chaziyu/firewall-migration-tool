"""Thin offline smoke tests for lifecycle ingestion and catalog safety."""

import json

import pytest

from fwmigrate.analysis.maintenance import catalog_snapshot as cs, lifecycle as lc
from scripts.maintenance import refresh_lifecycle as refresh


def _rss(title, description=""):
    return (
        f"<rss><channel><item><title>{title}</title>"
        f"<description><![CDATA[{description}]]></description>"
        "</item></channel></rss>"
    ).encode()


def _table(*rows):
    return ("<table>" + "".join(
        "<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>"
        for row in rows
    ) + "</table>").encode("utf-8")


def test_source_parsing():
    assert refresh.rss_records(_rss("FortiOS 7.4", "End of Support: 2030-01-01"))["7.4"]["eos"]
    hardware = _rss("FortiGate-60F", "Category: FortiGate<br>End of Support: 2030-01-01")
    assert refresh.rss_records(hardware, hardware=True)["FG-60F"]["eos"]
    assert refresh.fortios_latest(_rss("FortiOS 7.4.1")) == {"7.4": "7.4.1"}

    software = _table(("PAN-OS &amp; Panorama",), ("11.1", "2025-01-01", "2030-01-01"))
    assert refresh.panos_software(software)["11.1"]["eos"]
    hardware = _table(("End-of-Sale Product",), ("PAN-PA-410", "2028-01-01", "2030-01-01", "", "PAN-OS 11.1"))
    assert refresh.panos_hardware(hardware)["PA-410"]["end_of_life"]
    assert refresh.panos_compat(_table(("Palo Alto Networks Firewall Model", "PAN-OS 11.1"), ("PA-410", "&#10003;")))
    # The production parser deliberately rejects tables with fewer than 20 models.
    models = " ".join(f"FG-{i}F" for i in range(100, 120))
    page = b"<html><head><title>FortiOS 8.0.0</title></head><body>" + _table(("FortiGate", models)) + b"</body></html>"
    assert len(refresh.fortios_models(page)["models"]) == 20

    for branch, latest, panos in (("7.4", "7.4.1", False), ("11.1", "11.1.1-h1", True)):
        raw = json.dumps({"result": {"releases": [{"name": branch, "latest": {"name": latest}}]}}).encode()
        assert refresh.endoflife_branches(raw, panos=panos)[branch]["latest"] == latest

    asa = b"<html><h3>New Features in ASA 9.22(3)</h3><h4>Released: March 26, 2026</h4></html>"
    assert refresh.asa_releases(asa, "9.22")["latest"] == "9.22(3)"


def test_invalid_source():
    for raw in (b"not-json", b'{"result":{"releases":[]}}'):
        with pytest.raises(ValueError):
            refresh.endoflife_branches(raw)
    with pytest.raises(ValueError):
        refresh.fortios_latest(b"<rss><channel/></rss>")
    with pytest.raises(ValueError):
        refresh.panos_software(b"<table/>")
    assert not refresh.valid_source_data("rss", {"7.4": "7.6.1"})


def test_catalog_update_safety(tmp_path):
    path = tmp_path / "catalog.json"
    path.write_text('{"branches":{"11.1":{"latest":"11.1.2","latest_date":"2026-01-01"}}}', encoding="utf-8")
    before = path.read_bytes()

    def failed_refresh(data):
        data["branches"].clear()
        raise ValueError("invalid source")

    with pytest.raises(ValueError):
        refresh.update_catalog(path, failed_refresh, write=True)
    assert path.read_bytes() == before

    def older_release(data):
        entry = data["branches"]["11.1"]
        refresh.patch(entry, {"latest": "11.1.1"}, refresh.PA_SOFTWARE, lc._parse_panos_version_tuple)

    assert not refresh.update_catalog(path, older_release, write=True)
    assert path.read_bytes() == before

    entry = {"eos": "2030-01-01", "field_provenance": {"eos": {"verification_status": "verified"}}}
    refresh.merge_dates(entry, {"eos": "2029-01-01"}, refresh.FG_ENDOFLIFE, False, [])
    assert entry["eos"] == "2030-01-01"


def test_bundled_catalog_runtime(monkeypatch):
    def unexpected_network(*args):
        pytest.fail("Bundled lookup must not require network access")

    monkeypatch.setattr(cs, "_fetch", unexpected_network)
    lc.clear_lifecycle_cache()
    try:
        raws = cs._bundled_raws()
        manifest = cs.manifest_for(raws)
        cs.validate_manifest(manifest)
        for name in cs.NAMES:
            cs.validate_catalog(name, raws[name], manifest["files"][name])
        for result in (
            lc.evaluate_fortigate_lifecycle("FG-60F", "7.4.1", allow_online=False),
            lc.evaluate_paloalto_lifecycle("11.1.1", allow_online=False),
            lc.evaluate_cisco_asa_lifecycle("9.22(3)"),
        ):
            assert result["source_label"] == "Bundled catalog"
    finally:
        lc.clear_lifecycle_cache()


@pytest.fixture
def reset_catalog(monkeypatch):
    monkeypatch.delenv("DISABLE_ONLINE_CHECKS", raising=False)
    monkeypatch.delenv("FWMIGRATE_DISABLE_ONLINE_CHECKS", raising=False)
    cs.reset()
    yield
    cs.reset()


def test_bad_hash_and_old_catalog_leave_snapshot_intact(reset_catalog):
    cs.configure(browser=True)
    raws = cs._bundled_raws()
    manifest = cs.manifest_for(raws)
    cs.accept(manifest, {})
    name = cs.NAMES[0]
    with pytest.raises(ValueError):
        cs.accept(manifest, {name: "{}"})
    data = json.loads(raws[name])
    data["updated_at"] = "2000-01-01"
    raws[name] = json.dumps(data).encode()
    with pytest.raises(ValueError):
        cs.accept(cs.manifest_for(raws), {name: raws[name].decode()})
    cs.failed()
    assert cs.read(name, {})[1]["source_label"] == "Cached catalog"


def test_manifest_rejects_unexpected_files(reset_catalog):
    manifest = cs.manifest_for(cs._bundled_raws())
    manifest["files"]["../../secret"] = manifest["files"][cs.NAMES[0]]
    with pytest.raises(ValueError):
        cs.validate_manifest(manifest)


def test_preview_can_read_snapshot_while_network_refresh_is_blocked(monkeypatch, reset_catalog):
    from threading import Event, Thread
    cs.configure()
    started, release = Event(), Event()
    def fetch(name, limit):
        started.set()
        assert release.wait(3)
        raise OSError("offline")
    monkeypatch.setattr(cs, "_fetch", fetch)
    thread = Thread(target=cs.refresh)
    thread.start()
    try:
        assert started.wait(3)
        assert cs.read(cs.NAMES[0], {"bundled": True})[0] == {"bundled": True}
    finally:
        release.set()
        thread.join(3)
    assert not thread.is_alive()


def test_panos_persistent_cache_round_trip_and_corruption_recovery(tmp_path, reset_catalog):
    cs.configure(tmp_path)
    raws = cs._bundled_raws()
    name = cs.NAMES[2]
    data = json.loads(raws[name])
    data["branches"]["11.2"].update(latest="11.2.16-h9", latest_date="2026-12-23")
    raws[name] = json.dumps(data).encode()
    cs.accept(cs.manifest_for(raws), {name: raws[name].decode()})
    cs.configure(tmp_path)
    restored = lc.evaluate_paloalto_lifecycle("11.2.16-h9", cache_only=True)
    assert restored["latest_in_branch"] == "11.2.16-h9"
    assert restored["source_label"] == "Cached catalog"
    assert restored["last_successful_update"]
    (tmp_path / "catalog-snapshot-v1.json").write_text("{corrupt", encoding="utf-8")
    cs.configure(tmp_path)
    fallback = lc.evaluate_paloalto_lifecycle("11.2.16-h9", cache_only=True)
    assert fallback["source_label"] == "Bundled catalog"
    assert fallback["latest_in_branch"] == lc._load_pa_bundled_catalog()["branches"]["11.2"]["latest"]


def test_stale_snapshot_survives_failure_with_retry_interval(monkeypatch, reset_catalog):
    clock = [100000.0]
    monkeypatch.setattr(cs, "time", lambda: clock[0])
    cs.configure()
    manifest = cs.manifest_for(cs._bundled_raws())
    cs.accept(manifest, {})
    clock[0] += cs.TTL + 1
    calls = []
    def fail(name, limit):
        calls.append(name)
        raise OSError("offline")
    monkeypatch.setattr(cs, "_fetch", fail)
    cs.refresh()
    cs.refresh()
    assert calls == ["manifest.json"]
    assert cs.read(cs.NAMES[2], {})[1]["data_freshness"] == "stale"
    assert cs.read(cs.NAMES[2], {})[1]["source_label"] == "Cached catalog"
    clock[0] += cs.RETRY + 1
    cs.refresh()
    assert len(calls) == 2


def test_single_flight_manifest_refresh(monkeypatch, reset_catalog):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    cs.configure()
    entered, release = Event(), Event()
    manifest = cs.manifest_for(cs._bundled_raws())
    calls = []
    def fetch(name, limit):
        calls.append(name)
        entered.set()
        assert release.wait(3)
        return json.dumps(manifest).encode()
    monkeypatch.setattr(cs, "_fetch", fetch)
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(cs.refresh) for _ in range(4)]
        try:
            assert entered.wait(3)
        finally:
            release.set()
        for future in futures:
            future.result(timeout=5)
    assert calls == ["manifest.json"]
    assert cs.read(cs.NAMES[0], {})[1]["source_label"] == "Online catalog"
