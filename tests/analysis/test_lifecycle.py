"""Unit tests for FortiGate and PAN-OS lifecycle & firmware evaluation."""

from __future__ import annotations

from datetime import date
from pathlib import Path
from io import BytesIO
from concurrent.futures import ThreadPoolExecutor
from threading import Event, Lock
import pytest

from fwmigrate.analysis.maintenance import lifecycle as lifecycle_eval, catalog_snapshot
from fwmigrate.source_reporting import lifecycle


@pytest.fixture(autouse=True)
def _reset_cache(monkeypatch):
    monkeypatch.delenv("DISABLE_ONLINE_CHECKS", raising=False)
    monkeypatch.delenv("FWMIGRATE_DISABLE_ONLINE_CHECKS", raising=False)
    monkeypatch.setattr(lifecycle_eval, "urlopen", lambda *args, **kwargs: (_ for _ in ()).throw(OSError("Network disabled in unit tests")))
    monkeypatch.setattr(lifecycle_eval, "_persistent_cache_path", None)
    lifecycle_eval.clear_lifecycle_cache()
    catalog_snapshot.reset(legacy=True)
    yield
    lifecycle_eval.clear_lifecycle_cache()
    lifecycle_eval.configure_persistent_lifecycle_cache(None)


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
    payload = lifecycle_eval.json_loads((fixtures / "endoflife-fortios.json").read_text(encoding="utf-8"))
    assert payload["result"]["releases"]
    import xml.etree.ElementTree as ET
    for name in ("fortinet-firmware.xml", "fortinet-hardware.xml", "fortinet-software.xml"):
        root = ET.fromstring((fixtures / name).read_text(encoding="utf-8-sig"))
        assert root.tag == "rss" and root.find("channel") is not None
    assert lifecycle_eval._CATALOG_PATH.name == "fortigate_lifecycle.json"
    assert lifecycle_eval._CATALOG_PATH.parent.name == "lifecycle_data"
    assert "analysis" in str(lifecycle_eval._CATALOG_PATH) and "maintenance" in str(lifecycle_eval._CATALOG_PATH)


def test_failed_source_uses_bounded_exponential_backoff(monkeypatch):
    now = [10.0]
    monkeypatch.setattr(lifecycle_eval, "monotonic", lambda: now[0])
    state = lifecycle_eval._SourceCacheState()
    monkeypatch.setitem(lifecycle_eval._live_cache, "test", state)
    calls = []
    def fail():
        calls.append(1)
        raise TimeoutError
    assert lifecycle_eval._refresh_source("test", fail) is None
    assert state.next_retry_at == 310.0
    assert lifecycle_eval._refresh_source("test", fail) is None
    assert len(calls) == 1
    now[0] = 311.0
    lifecycle_eval._refresh_source("test", fail)
    assert state.next_retry_at == 911.0


def test_persistent_cache_round_trip_and_corruption_recovery(tmp_path, monkeypatch):
    lifecycle_eval.configure_persistent_lifecycle_cache(tmp_path)
    data = {"7.6": {"release_date": "2024-01-01", "eoes": None, "eos": None, "latest": None}}
    monkeypatch.setattr(lifecycle_eval, "_fetch_endoflife_branches", lambda: data)
    assert lifecycle_eval._refresh_source("endoflife", lifecycle_eval._fetch_endoflife_branches) == data
    path = tmp_path / "fortigate-lifecycle-cache.json"
    assert path.exists() and path.stat().st_size <= lifecycle_eval._MAX_PERSISTENT_CACHE_BYTES

    lifecycle_eval.clear_lifecycle_cache()
    lifecycle_eval.configure_persistent_lifecycle_cache(tmp_path)
    restored, _rss = lifecycle_eval._get_live_data(True, cache_only=True)
    assert restored == data

    path.write_text("{corrupt", encoding="utf-8")
    lifecycle_eval.clear_lifecycle_cache()
    lifecycle_eval.configure_persistent_lifecycle_cache(tmp_path)
    restored, _rss = lifecycle_eval._get_live_data(True, cache_only=True)
    assert restored is None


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
    called = []
    monkeypatch.setattr(lifecycle_eval, "_fetch_endoflife_branches", lambda: called.append("eol") or {})
    monkeypatch.setattr(lifecycle_eval, "_fetch_fortinet_rss_latest", lambda: called.append("rss") or {})
    monkeypatch.setattr(lifecycle_eval, "_fetch_panos_endoflife_branches", lambda: called.append("pa") or {})

    # cache_only=True must not make HTTP calls when cache is cold, and sets needs_live_refresh=True
    fg_cold = lifecycle_eval.evaluate_fortigate_lifecycle("FGT60F", "7.4.13", cache_only=True)
    pa_cold = lifecycle_eval.evaluate_paloalto_lifecycle("11.1.16-h6", cache_only=True)
    assert called == []
    assert fg_cold["needs_live_refresh"] is True
    assert pa_cold["needs_live_refresh"] is True

    # DISABLE_ONLINE_CHECKS=1 disables needs_live_refresh and outbound checks
    monkeypatch.setenv("DISABLE_ONLINE_CHECKS", "1")
    fg_offline = lifecycle_eval.evaluate_fortigate_lifecycle("FGT60F", "7.4.13", cache_only=True)
    pa_offline = lifecycle_eval.evaluate_paloalto_lifecycle("11.1.16-h6", cache_only=False)
    assert fg_offline["needs_live_refresh"] is False
    assert pa_offline["needs_live_refresh"] is False
    assert called == []


def test_live_refresh_warm_cache_and_failure_fallback(monkeypatch):
    calls = {"fg": 0, "rss": 0, "pa": 0}

    def fake_fg():
        calls["fg"] += 1
        return {"7.4": {"release_date": "2023-05-11", "eoes": "2027-05-11", "eos": "2028-11-11", "latest": "7.4.99"}}

    def fake_rss():
        calls["rss"] += 1
        return {"7.4": "7.4.99"}

    def fake_pa():
        calls["pa"] += 1
        return {"11.1": {"release_date": "2023-11-03", "eos": "2027-05-03", "latest": "11.1.99", "latest_date": "2026-11-24"}}

    monkeypatch.setattr(lifecycle_eval, "_fetch_endoflife_branches", fake_fg)
    monkeypatch.setattr(lifecycle_eval, "_fetch_fortinet_rss_latest", fake_rss)
    monkeypatch.setattr(lifecycle_eval, "_fetch_panos_endoflife_branches", fake_pa)

    fg_live = lifecycle_eval.evaluate_fortigate_lifecycle("FGT60F", "7.4.13", cache_only=False)
    assert fg_live["latest_in_branch"] == "7.4.99"
    assert fg_live["source_label"] == "Live (endoflife.date + Fortinet RSS)"

    # Subsequent cache_only=True hits warm cache and does not request refresh
    fg_warm = lifecycle_eval.evaluate_fortigate_lifecycle("FGT60F", "7.4.13", cache_only=True)
    assert fg_warm["needs_live_refresh"] is False
    assert fg_warm["latest_in_branch"] == "7.4.99"
    assert calls["fg"] == 1 and calls["rss"] == 1

    # Network failure falls back gracefully to offline snapshot
    lifecycle_eval.clear_lifecycle_cache()
    monkeypatch.setattr(lifecycle_eval, "_fetch_panos_endoflife_branches", lambda: (_ for _ in ()).throw(OSError("offline")))
    pa_fallback = lifecycle_eval.evaluate_paloalto_lifecycle("11.1.16-h6", cache_only=False)
    assert "offline" in pa_fallback["source_label"].lower()
    assert pa_fallback["latest_in_branch"] == lifecycle_eval._load_pa_bundled_catalog()["branches"]["11.1"]["latest"]


def test_excel_row_builders():
    fg_res = lifecycle_eval.evaluate_fortigate_lifecycle("FGT60F", "7.4.13", allow_online=False)
    fg_rows = dict(lifecycle.build_fortigate_lifecycle_excel_rows(fg_res))
    assert "Lifecycle Status" in fg_rows
    assert fg_rows["Hardware Model"] == "FortiGate-60F"
    assert "Offline snapshot" in fg_rows["Lifecycle Data Source"]

    pa_res = lifecycle_eval.evaluate_paloalto_lifecycle("11.1.16-h6", allow_online=False)
    pa_rows = dict(lifecycle.build_paloalto_lifecycle_excel_rows(pa_res))
    assert "Lifecycle Status" in pa_rows
    assert "11.1.16-h6" in pa_rows["Current PAN-OS"]
    assert "offline" in pa_rows["Lifecycle Data Source"].lower()


def test_paloalto_captured_responses_and_catalog_schema(monkeypatch):
    fixtures = Path(__file__).parents[1] / "fixtures" / "lifecycle" / "paloalto"
    payload = lifecycle_eval.json_loads((fixtures / "endoflife-pan-os.json").read_text(encoding="utf-8"))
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

    captured = (fixtures / "endoflife-pan-os.json").read_bytes()
    monkeypatch.setattr(lifecycle_eval, "urlopen", lambda *_args, **_kwargs: BytesIO(captured))
    parsed = lifecycle_eval._fetch_panos_endoflife_branches()
    assert parsed["11.2"]["latest"].endswith("-h5")
    assert parsed["11.2"]["latest_date"] == "2026-12-13"
    monkeypatch.setattr(lifecycle_eval, "urlopen", lambda *_args, **_kwargs: BytesIO(b'{"result":{"releases":[]}}'))
    with pytest.raises(ValueError):
        lifecycle_eval._fetch_panos_endoflife_branches()
    partial = {"result": {"releases": [
        {"name": "11.1", "releaseDate": "2023-11-03", "eolFrom": "2027-05-03", "latest": {"name": "11.1.16-h9", "date": None}},
        {"name": "invalid-branch", "latest": {"name": "bad"}},
    ]}}
    monkeypatch.setattr(lifecycle_eval, "urlopen", lambda *_args, **_kwargs: BytesIO(lifecycle_eval.json_dumps(partial).encode()))
    parsed_partial = lifecycle_eval._fetch_panos_endoflife_branches()
    assert parsed_partial == {"11.1": {"release_date": "2023-11-03", "eos": "2027-05-03",
                                       "latest": "11.1.16-h9", "latest_date": None}}
    monkeypatch.setattr(lifecycle_eval, "urlopen", lambda *_args, **_kwargs: BytesIO(b"not-json"))
    with pytest.raises(ValueError):
        lifecycle_eval._fetch_panos_endoflife_branches()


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


def test_paloalto_persistent_cache_round_trip_and_field_pairing(tmp_path, monkeypatch):
    lifecycle_eval.configure_persistent_lifecycle_cache(tmp_path)
    data = {"11.2": {"release_date": "2024-05-02", "eos": "2027-05-02",
                      "latest": "11.2.16-h9", "latest_date": "2026-12-10"}}
    monkeypatch.setattr(lifecycle_eval, "_fetch_panos_endoflife_branches", lambda: data)
    assert lifecycle_eval._get_pa_live_data(True) == data
    assert lifecycle_eval._merge_pa_branches(
        {"11.2": {"latest": "11.2.16-h8", "latest_date": "2026-12-01"}},
        {"11.2": {"latest": "11.2.16-h9", "latest_date": None}},
    )["11.2"]["latest_date"] is None

    lifecycle_eval.clear_lifecycle_cache()
    lifecycle_eval.configure_persistent_lifecycle_cache(tmp_path)
    restored = lifecycle_eval.evaluate_paloalto_lifecycle("11.2.16-h9", allow_online=True, cache_only=True)
    assert restored["latest_in_branch"] == "11.2.16-h9"
    assert "cached" in restored["source_label"].lower()
    assert restored["last_successful_update"]

    cache_path = tmp_path / "fortigate-lifecycle-cache.json"
    cache_path.write_text("{corrupt", encoding="utf-8")
    lifecycle_eval.clear_lifecycle_cache()
    lifecycle_eval.configure_persistent_lifecycle_cache(tmp_path)
    assert lifecycle_eval._get_pa_live_data(True, cache_only=True) is None


def test_paloalto_empty_response_is_rejected_and_last_good_survives(monkeypatch):
    good = {"11.2": {"release_date": "2024-05-02", "eos": "2027-05-02", "latest": "11.2.16-h9", "latest_date": None}}
    monkeypatch.setattr(lifecycle_eval, "_fetch_panos_endoflife_branches", lambda: good)
    assert lifecycle_eval._get_pa_live_data(True) == good
    state = lifecycle_eval._live_cache[lifecycle_eval._PA_LIVE_SOURCE]
    state.last_success_at = lifecycle_eval.monotonic() - lifecycle_eval._LIVE_CACHE_TTL_SECONDS - 1
    monkeypatch.setattr(lifecycle_eval, "_fetch_panos_endoflife_branches", lambda: {})
    assert lifecycle_eval._get_pa_live_data(True) == good
    assert state.failure_count == 1
    assert state.last_error == "ValueError"

    state.last_success_at = lifecycle_eval.monotonic() - lifecycle_eval._LIVE_CACHE_TTL_SECONDS - 1
    state.next_retry_at = None
    monkeypatch.setattr(lifecycle_eval, "_fetch_panos_endoflife_branches", lambda: (_ for _ in ()).throw(TimeoutError()))
    result = lifecycle_eval.evaluate_paloalto_lifecycle("11.2.16-h9", allow_online=True, today=date(2026, 12, 15))
    assert result["latest_in_branch"] == "11.2.16-h9"
    assert "stale" in result["source_label"].lower()


def test_paloalto_single_flight_refresh(monkeypatch):
    entered = Event()
    release = Event()
    call_lock = Lock()
    calls = [0]
    data = {"11.2": {"release_date": "2024-05-02", "eos": "2027-05-02", "latest": "11.2.16-h9", "latest_date": None}}

    def fetch():
        with call_lock:
            calls[0] += 1
        entered.set()
        release.wait(timeout=2)
        return data

    monkeypatch.setattr(lifecycle_eval, "_fetch_panos_endoflife_branches", fetch)
    with ThreadPoolExecutor(max_workers=5) as executor:
        futures = [executor.submit(lifecycle_eval._get_pa_live_data, True) for _ in range(5)]
        assert entered.wait(timeout=1)
        release.set()
        assert all(f.result(timeout=2) == data for f in futures)
    assert calls[0] == 1


def test_panos_final_branch_keeps_standard_support():
    result = lifecycle_eval.evaluate_paloalto_lifecycle("10.2.7", model_raw="PA-220", allow_online=False, today=date(2024, 1, 1))
    assert result["software_status"] == "standard_support"


def test_panos_secondary_feed_does_not_downgrade_snapshot():
    merged = lifecycle_eval._merge_pa_branches({"11.1": {"latest": "11.1.99"}}, {"11.1": {"latest": "11.1.16-h9", "latest_date": "2026-12-10"}})
    assert merged["11.1"]["latest"] == "11.1.99"


def test_cache_rejects_cross_branch_version():
    assert not lifecycle_eval._valid_cached_source_data("rss", {"7.4": "7.6.1"})
    assert not lifecycle_eval._valid_cached_source_data(lifecycle_eval._PA_LIVE_SOURCE, {"11.1": {"latest": "11.2.1"}})


def test_asa_unknown_support_and_interim_comparison(monkeypatch):
    monkeypatch.setattr(lifecycle_eval, "_load_asa_catalog", lambda: {"branches": {"9.24": {"latest": "9.24(1)10"}}})
    result = lifecycle_eval.evaluate_cisco_asa_lifecycle("9.24(1)2")
    assert result["branch_status"] == "unknown"
    assert result["patch_status"] == "update_available"
