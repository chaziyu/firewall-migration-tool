from pathlib import Path

from scripts.maintenance import refresh_lifecycle as refresh
from fwmigrate.analysis.maintenance import lifecycle as lc

FIXTURES = Path(__file__).parents[1] / "fixtures" / "lifecycle"


def test_official_sources_from_recorded_fixtures():
    fg = refresh.rss_records((FIXTURES / "fortinet-software.xml").read_bytes())
    assert fg["7.4"]["eos"] == "2028-11-11"
    hardware = refresh.rss_records((FIXTURES / "fortinet-hardware.xml").read_bytes(), True)
    assert hardware["FG-60D"]["eos"] == "2023-09-23"
    pa = refresh.panos_software((FIXTURES / "paloalto/software-eol.html").read_bytes())
    assert pa["12.2"]["standard_support_end"] == "2029-07-30"
    assert pa["12.2"]["extended_support_end"] == "2030-07-30"
    hardware = refresh.panos_hardware((FIXTURES / "paloalto/hardware-eol.html").read_bytes())
    assert hardware["PA-410"]["end_of_life"] == "2032-03-21"
    assert "FG-100F" in refresh.fortios_models((FIXTURES / "fortios-supported-models-8.0.html").read_bytes())["models"]
    assert refresh.panos_compat((FIXTURES / "paloalto/compatibility-ngfw.html").read_bytes())


def test_asa_release_headings_not_cross_references():
    source = b"<html><h3>New Features in ASA 9.22(3)</h3><h4>Released: March 26, 2026</h4><p>Also in 9.22(99)</p></html>"
    assert refresh.asa_releases(source, "9.22") == {"latest": "9.22(3)", "latest_date": "2026-03-26"}


def test_patch_does_not_regress_or_erase_date():
    entry = {"latest": "12.2.5", "latest_date": "2026-12-23"}
    refresh.patch(entry, {"latest": "12.2.4-h5"}, refresh.PA_SOFTWARE, lc._parse_panos_version_tuple)
    refresh.patch(entry, {"latest": "12.2.5"}, refresh.PA_SOFTWARE, lc._parse_panos_version_tuple)
    assert entry == {"latest": "12.2.5", "latest_date": "2026-12-23"}


def test_no_change_does_not_rewrite(tmp_path):
    path = tmp_path / "catalog.json"
    path.write_text('{"updated_at":"2026-12-16","branches":{}}')
    before = path.read_bytes()
    assert not refresh.update_catalog(path, lambda data: None, write=True)
    assert path.read_bytes() == before


def test_live_secondary_does_not_override_verified_fortios_date():
    data = {"7.4": {"eos": "2028-11-11", "field_provenance": {"eos": {"verification_status": "verified"}}}}
    assert lc._merge_branches(data, {"7.4": {"eos": "2027-01-01"}}, None)["7.4"]["eos"] == "2028-11-11"

def test_hardware_differences_do_not_delete_missing_models():
    diff = refresh.hardware_differences({"fg_compat": {"branch": "8.0", "models": ["FG-NEW-SYNTHETIC"]}})
    assert diff["fg_compat"]["new_positive_evidence"] == ["FG-NEW-SYNTHETIC"]
    assert diff["fg_compat"]["missing_requires_review"]
    assert "fg_hardware" not in diff


def test_asa_eol_requires_explicit_last_date_of_support():
    source = b"<table><tr><td>Last Date of Support: App SW</td><td>Support ends</td><td>September 30, 2028</td></tr></table>"
    assert refresh.asa_eol(source)["eos"] == "2028-09-30"


def test_panos_hardware_does_not_confuse_components_with_appliances():
    raw = b"<table><tr><th>End-of-Sale Product</th></tr><tr><td>PAN-PA-5450-AC-SYS PAN-PA-410</td><td>Mar 22, 2027</td><td>Mar 21, 2032</td><td></td><td>PAN-OS 12.1</td></tr></table>"
    assert set(refresh.panos_hardware(raw)) == {"PA-410"}

def test_asa_software_eol_discovery_excludes_hardware_notices():
    raw = b'<html><a href="/c/en/us/products/collateral/security/asa-firepower-services/example.html">End-of-Sale and End-of-Life Announcement for the Cisco Adaptive Security Appliance (ASA) Release 9.23(x)</a><a href="/c/en/us/products/collateral/security/asa-firepower-services/hardware.html">End-of-Life Announcement for the Cisco ASA 5506-X</a></html>'
    assert list(refresh.asa_eol_links(raw)) == ["9.23"]
