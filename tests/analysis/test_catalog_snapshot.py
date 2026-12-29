import json
import pytest

from fwmigrate.analysis.maintenance import catalog_snapshot as cs


@pytest.fixture(autouse=True)
def reset(monkeypatch):
    monkeypatch.delenv("DISABLE_ONLINE_CHECKS", raising=False)
    monkeypatch.delenv("FWMIGRATE_DISABLE_ONLINE_CHECKS", raising=False)
    cs.reset()
    yield
    cs.reset()


def test_manifest_and_all_bundled_catalogs():
    raws = cs._bundled_raws()
    manifest = cs.manifest_for(raws)
    cs.validate_manifest(manifest)
    for name in cs.NAMES:
        cs.validate_catalog(name, raws[name], manifest["files"][name])
    assert cs.missing(manifest) == []


def test_atomic_cache_and_download_only_changed(tmp_path):
    cs.configure(tmp_path)
    raws = cs._bundled_raws()
    name = cs.NAMES[0]
    data = json.loads(raws[name])
    data["branches"]["7.4"]["latest"] = "7.4.99"
    raws[name] = json.dumps(data).encode()
    manifest = cs.manifest_for(raws)
    assert cs.missing(manifest) == [name]
    cs.accept(manifest, {name: raws[name].decode()})
    assert cs.missing(manifest) == []
    assert cs.read(name, {})[0]["branches"]["7.4"]["latest"] == "7.4.99"
    cs.configure(tmp_path)
    assert cs.read(name, {})[1]["source_label"] == "Cached catalog"
    assert not cs.due()


def test_bad_hash_and_old_catalog_leave_snapshot_intact():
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


def test_403_falls_back_without_vendor_network(monkeypatch):
    cs.configure()
    calls = []
    def fail(name, limit):
        calls.append(name)
        raise OSError("403")
    monkeypatch.setattr(cs, "_fetch", fail)
    cs.refresh()
    cs.refresh()
    assert calls == ["manifest.json"]
    assert cs.read(cs.NAMES[0], {"bundled": True})[0] == {"bundled": True}


def test_manifest_rejects_unexpected_files():
    manifest = cs.manifest_for(cs._bundled_raws())
    manifest["files"]["../../secret"] = manifest["files"][cs.NAMES[0]]
    with pytest.raises(ValueError):
        cs.validate_manifest(manifest)

def test_preview_can_read_snapshot_while_network_refresh_is_blocked(monkeypatch):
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

def test_panos_persistent_cache_round_trip_and_corruption_recovery(tmp_path):
    from fwmigrate.analysis.maintenance import lifecycle as lc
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


def test_stale_snapshot_survives_failure_with_retry_interval(monkeypatch):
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


def test_single_flight_manifest_refresh(monkeypatch):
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


def test_shared_catalog_rejects_cross_branch_release():
    raws = cs._bundled_raws()
    name = cs.NAMES[2]
    data = json.loads(raws[name])
    data["branches"]["11.2"]["latest"] = "11.1.99"
    raws[name] = json.dumps(data).encode()
    with pytest.raises(ValueError):
        cs.accept(cs.manifest_for(raws), {name: raws[name].decode()})
