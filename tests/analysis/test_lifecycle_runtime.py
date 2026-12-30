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
