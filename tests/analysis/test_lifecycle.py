"""Unit tests for FortiGate and PAN-OS lifecycle & firmware evaluation."""

from __future__ import annotations

from datetime import date
from pathlib import Path
import json
import pytest

from fwmigrate.analysis.maintenance import lifecycle as lifecycle_eval, catalog_snapshot
from fwmigrate.source_reporting import lifecycle


@pytest.fixture(autouse=True)
def _reset_cache(monkeypatch):
    monkeypatch.delenv("DISABLE_ONLINE_CHECKS", raising=False)
    monkeypatch.delenv("FWMIGRATE_DISABLE_ONLINE_CHECKS", raising=False)
    monkeypatch.setattr(catalog_snapshot, "_fetch", lambda *args: (_ for _ in ()).throw(AssertionError("Unexpected network")))
    lifecycle_eval.clear_lifecycle_cache()
    yield
    lifecycle_eval.clear_lifecycle_cache()


def test_fortigate_model_normalization_and_serial_derivation():
    assert lifecycle_eval.normalize_fortigate_model("FGT60F") == "FG-60F"
    assert lifecycle_eval.normalize_fortigate_model("fg100e") == "FG-100E"
    assert lifecycle_eval.normalize_fortigate_model("FGVM64") == "FG-VM"
    assert lifecycle_eval.normalize_fortigate_model("FortiGate-200F") == "FG-200F"
    assert lifecycle_eval.normalize_fortigate_model("Unknown") == ""

    assert lifecycle_eval.derive_fortigate_model_from_serial("FGT60FTK21012345") == ""
    assert lifecycle_eval.derive_fortigate_model_from_serial("FGVM02TM21001234") == ""
    assert lifecycle_eval.derive_fortigate_model_from_serial("Unknown") == ""


def test_catalog_alias_collision_and_longest_verified_serial_prefix():
    models = {
        "FG-60F": {"aliases": ["FGT60F"], "serial_prefixes": ["FGT60"]},
        "FG-61F": {"aliases": ["FGT61F"], "serial_prefixes": ["FGT60FT"]},
    }
    assert lifecycle_eval._lookup_model_entry("fgt60f", models)[0] == "FG-60F"
    assert lifecycle_eval.derive_fortigate_model_from_serial("FGT60FT123456", models) == "FG-61F"
    models["FG-61F"]["aliases"].append("FGT60F")
    assert lifecycle_eval._lookup_model_entry("FGT60F", models)[1] is None
    assert lifecycle_eval._model_indexes(models)[1]["FGT60F"] == ["FG-60F", "FG-61F"]


def test_unverified_hardware_suppresses_upgrade_recommendation():
    result = lifecycle_eval.evaluate_fortigate_lifecycle(
        "FG-60F", "7.4.1", allow_online=False, today=date(2026, 11, 24)
    )
    assert result["hardware_verified"] is False
    assert result["latest_compatible_firmware"] is None
    assert result["upgrade_recommendation"] is None


def test_captured_live_responses_parse_and_catalog_is_packaged_source():
    fixtures = Path(__file__).parents[1] / "fixtures" / "lifecycle"
    payload = json.loads((fixtures / "endoflife-fortios.json").read_text(encoding="utf-8"))
    assert payload["result"]["releases"]
    import xml.etree.ElementTree as ET
    for name in ("fortinet-firmware.xml", "fortinet-hardware.xml", "fortinet-software.xml"):
        root = ET.fromstring((fixtures / name).read_text(encoding="utf-8-sig"))
        assert root.tag == "rss" and root.find("channel") is not None
    assert lifecycle_eval._CATALOG_PATH.name == "fortigate_lifecycle.json"
    assert lifecycle_eval._CATALOG_PATH.parent.name == "lifecycle_data"
    assert "analysis" in str(lifecycle_eval._CATALOG_PATH) and "maintenance" in str(lifecycle_eval._CATALOG_PATH)


def test_fortigate_variant_suffix_fallback_and_vm_handling():
    res_poe = lifecycle_eval.evaluate_fortigate_lifecycle(
        "FG-60F-POE",
        "7.4.13",
        allow_online=False,
        today=date(2026, 11, 24),
    )
    assert res_poe["model_known"] is False
    assert res_poe["hw_status"] == "unknown"

    res_vm = lifecycle_eval.evaluate_fortigate_lifecycle(
        "FGVM64",
        "7.4.13",
        allow_online=False,
        today=date(2026, 11, 24),
    )
    assert res_vm["is_vm"] is True
    assert res_vm["hw_status"] == "vm"
    assert res_vm["badge_text"] == "Hardware Unverified"
    assert res_vm["badge_variant"] == "muted"


def test_fortigate_badge_priority_order():
    today = date(2026, 11, 24)

    # Unverified hardware data cannot assert a hardware EOS result.
    hw_eos = lifecycle_eval.evaluate_fortigate_lifecycle(
        "FGT60D",
        "6.0.1",
        allow_online=False,
        today=today,
    )
    assert hw_eos["badge_text"] == "Branch EOS"
    assert hw_eos["badge_variant"] == "deny"

    # Branch EOS beats Patch Available on active hardware
    branch_eos = lifecycle_eval.evaluate_fortigate_lifecycle(
        "FGT60F",
        "7.2.1",
        allow_online=False,
        today=today,
    )
    assert branch_eos["badge_text"] == "Branch EOS"
    assert branch_eos["badge_variant"] == "deny"

    # Patch Available when branch is supported and newer patch exists
    patch_avail = lifecycle_eval.evaluate_fortigate_lifecycle(
        "FGT60F",
        "7.4.1",
        allow_online=False,
        today=today,
    )
    assert patch_avail["badge_text"] == "Hardware Unverified"
    assert patch_avail["badge_variant"] == "muted"


def test_fortigate_verified_serial_prefix_never_leaks_serial_in_card(monkeypatch):
    catalog = lifecycle_eval._load_bundled_catalog()
    monkeypatch.setattr(lifecycle_eval, "_load_bundled_catalog", lambda: {
        **catalog, "models": {"FG-60F": {"aliases": ["FGT60F"], "serial_prefixes": ["FGT60FT"],
        "verification_status": "unverified", "field_verification": {"eos": "unverified"}}}
    })
    res = lifecycle_eval.evaluate_fortigate_lifecycle(
        None,
        "7.4.13",
        serial_raw="FGT60FTK99999999",
        allow_online=False,
        today=date(2026, 11, 24),
    )
    card = lifecycle.build_fortigate_lifecycle_card(res)
    assert res["model_canonical"] == "FG-60F"
    assert "FGT60FTK99999999" not in str(card)
    assert card["refresh_params"] == {
        "vendor": "fortigate",
        "model": "FG-60F",
        "firmware": "7.4.13",
    }


def test_panos_version_tuple_and_badge_priority(monkeypatch):
    catalog = lifecycle_eval._load_pa_bundled_catalog()
    branches = {key: {**entry, "latest": None, "latest_date": None} for key, entry in catalog["branches"].items()}
    monkeypatch.setattr(lifecycle_eval, "_load_pa_bundled_catalog", lambda: {**catalog, "branches": branches})
    assert lifecycle_eval._parse_panos_version_tuple("10.2.7") < lifecycle_eval._parse_panos_version_tuple("10.2.7-h3")
    assert lifecycle_eval._parse_panos_version_tuple("10.2.7-h3") < lifecycle_eval._parse_panos_version_tuple("10.2.18-h15")

    today = date(2026, 11, 24)
    eol = lifecycle_eval.evaluate_paloalto_lifecycle("10.2.7", allow_online=False, today=today)
    assert eol["software_status"] == "extended_support"
    assert eol["badge_text"] == "Hardware Compatibility Unverified"
    assert eol["badge_variant"] == "muted"

    patch_avail = lifecycle_eval.evaluate_paloalto_lifecycle("11.1.4-h1", allow_online=False, today=today)
    assert patch_avail["patch_status"] == "unknown"
    assert patch_avail["recommended_firmware"] is None
    assert patch_avail["badge_variant"] == "muted"

    eol_soon = lifecycle_eval.evaluate_paloalto_lifecycle("11.1.16-h6", allow_online=False, today=today)
    assert eol_soon["badge_text"] == "Hardware Compatibility Unverified"
    assert eol_soon["badge_variant"] == "muted"

    up_to_date = lifecycle_eval.evaluate_paloalto_lifecycle("12.1.10-h6", allow_online=False, today=today)
    assert up_to_date["badge_text"] == "Hardware Compatibility Unverified"
    assert up_to_date["badge_variant"] == "muted"

    schema_only = lifecycle_eval.evaluate_paloalto_lifecycle(
        "11.1.0",
        is_exact_version=False,
        allow_online=False,
        today=today,
    )
    card = lifecycle.build_paloalto_lifecycle_card(schema_only)
    current_version = next(row["value"] for row in card["rows"] if row["label"] == "Current PAN-OS")
    assert "XML schema version" in current_version
    assert card["refresh_params"]["exact"] is False


def test_cache_only_and_disable_online_checks(monkeypatch):
    catalog_snapshot.configure()
    fg = lifecycle_eval.evaluate_fortigate_lifecycle("FGT60F", "7.4.13", cache_only=True)
    pa = lifecycle_eval.evaluate_paloalto_lifecycle("11.1.16-h6", cache_only=True)
    assert fg["needs_live_refresh"] and pa["needs_live_refresh"]
    monkeypatch.setenv("DISABLE_ONLINE_CHECKS", "1")
    assert not lifecycle_eval.evaluate_fortigate_lifecycle("FGT60F", "7.4.13", cache_only=True)["needs_live_refresh"]
    assert not lifecycle_eval.evaluate_paloalto_lifecycle("11.1.16-h6", cache_only=True)["needs_live_refresh"]
    assert not lifecycle_eval.evaluate_cisco_asa_lifecycle("9.22(2)")["needs_live_refresh"]


def test_excel_row_builders():
    fg_res = lifecycle_eval.evaluate_fortigate_lifecycle("FGT60F", "7.4.13", allow_online=False)
    fg_rows = dict(lifecycle.build_fortigate_lifecycle_excel_rows(fg_res))
    assert "Lifecycle Status" in fg_rows
    assert fg_rows["Hardware Model"] == "FortiGate-60F"
    assert fg_rows["Lifecycle Data Source"] == "Bundled catalog"

    pa_res = lifecycle_eval.evaluate_paloalto_lifecycle("11.1.16-h6", allow_online=False)
    pa_rows = dict(lifecycle.build_paloalto_lifecycle_excel_rows(pa_res))
    assert "Lifecycle Status" in pa_rows
    assert "11.1.16-h6" in pa_rows["Current PAN-OS"]
    assert pa_rows["Lifecycle Data Source"] == "Bundled catalog"


def test_paloalto_captured_responses_and_catalog_schema():
    fixtures = Path(__file__).parents[1] / "fixtures" / "lifecycle" / "paloalto"
    payload = json.loads((fixtures / "endoflife-pan-os.json").read_text(encoding="utf-8"))
    releases = payload["result"]["releases"]
    assert releases and any(rel["latest"].get("name", "").endswith("-h5") for rel in releases)
    assert (fixtures / "hardware-eol.html").stat().st_size > 0
    assert (fixtures / "software-eol.html").stat().st_size > 0
    assert (fixtures / "compatibility-ngfw.html").stat().st_size > 0

    catalog = lifecycle_eval._load_pa_bundled_catalog()
    assert catalog["schema_version"] == 2
    assert catalog["branches"]["10.2"]["field_verification"]["extended_support_end"] == "verified"
    assert catalog["models"]["PA-220"]["end_of_life"] == "2028-01-31"
    assert lifecycle_eval._model_indexes(catalog["models"])[1] == {}



def test_paloalto_model_alias_collision_and_unknown_hardware_are_safe(monkeypatch):
    catalog = lifecycle_eval._load_pa_bundled_catalog()
    models = dict(catalog["models"])
    models["PA-220-OTHER"] = {"aliases": ["PA220"], "field_verification": {}}
    monkeypatch.setattr(lifecycle_eval, "_load_pa_bundled_catalog", lambda: {**catalog, "models": models})
    result = lifecycle_eval.evaluate_paloalto_lifecycle("10.2.10-h4", model_raw="PA220", allow_online=False,
                                                    today=date(2026, 12, 15))
    assert lifecycle_eval._pa_model_indexes(models)[1]["PA220"] == ["PA-220", "PA-220-OTHER"]
    assert result["hardware_model_canonical"] == "Unknown"
    assert result["badge_variant"] == "muted"
    assert result["recommended_firmware"] is None
    assert result["firmware_compatibility_status"] == "unverified"

    verified_prefixes = {
        "PA-A": {"serial_prefixes": ["PA-SER"], "field_verification": {"serial_prefixes": "verified"}},
        "PA-B": {"serial_prefixes": ["PA-SER-2"], "field_verification": {"serial_prefixes": "verified"}},
        "PA-C": {"serial_prefixes": ["UNVERIFIED"], "field_verification": {"serial_prefixes": "unverified"}},
    }
    assert lifecycle_eval.derive_paloalto_model_from_serial("PA-SER-2-123", verified_prefixes) == "PA-B"
    assert lifecycle_eval.derive_paloalto_model_from_serial("UNVERIFIED123", verified_prefixes) == ""


def test_paloalto_verified_model_support_and_unknown_recommendation():
    today = date(2027, 6, 1)
    pa220 = lifecycle_eval.evaluate_paloalto_lifecycle("10.2.18-h16", model_raw="PA220", allow_online=False, today=today)
    assert pa220["hardware_model_canonical"] == "PA-220"
    assert pa220["hardware_status"] == "active"
    assert pa220["firmware_compatibility_status"] == "compatible"
    assert pa220["final_supported_os"] == "10.2"
    assert pa220["hardware_specific_support_end"] == "2028-01-31"
    assert pa220["hardware_specific_support_status"] == "extended_support"
    assert pa220["recommended_firmware"] is None
    assert pa220["latest_compatible_firmware"] is None

    incompatible = lifecycle_eval.evaluate_paloalto_lifecycle("11.1.16-h9", model_raw="PA-220", allow_online=False, today=today)
    assert incompatible["firmware_compatibility_status"] == "incompatible"
    assert incompatible["recommended_firmware"] is None


def test_paloalto_schema_version_does_not_compare_patches_or_recommend():
    schema = lifecycle_eval.evaluate_paloalto_lifecycle("11.1.0", is_exact_version=False,
                                                    model_raw="PA-220", allow_online=False)
    assert schema["installed_version_evidence"] == "schema_only"
    assert schema["patch_status"] == "unknown"
    assert schema["recommended_firmware"] is None


def test_panos_final_branch_keeps_standard_support():
    result = lifecycle_eval.evaluate_paloalto_lifecycle("10.2.7", model_raw="PA-220", allow_online=False, today=date(2024, 1, 1))
    assert result["software_status"] == "standard_support"


def test_asa_unknown_support_and_interim_comparison(monkeypatch):
    monkeypatch.setattr(lifecycle_eval, "_load_asa_catalog", lambda: {"branches": {"9.24": {"latest": "9.24(1)10"}}})
    result = lifecycle_eval.evaluate_cisco_asa_lifecycle("9.24(1)2")
    assert result["branch_status"] == "unknown"
    assert result["patch_status"] == "update_available"
