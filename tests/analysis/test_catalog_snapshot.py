import json
import pytest

from fwmigrate.analysis.maintenance import catalog_snapshot as cs


@pytest.fixture(autouse=True)
def reset():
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
