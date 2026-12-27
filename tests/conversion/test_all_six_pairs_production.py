"""Permanent production acceptance tests for all six unified conversion pairs."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from fwmigrate.application.contracts import AnalysisResult
from fwmigrate.conversion.builtin import register_builtin_conversion_pairs
from fwmigrate.conversion.cache import ConversionCache
import fwmigrate.conversion.cisco_asa_to_fortigate.converter as af_conv
import fwmigrate.conversion.cisco_asa_to_palo_alto.converter as ap_conv
from fwmigrate.conversion.checkpoint_to_fortigate.planner import CheckPointToFortiGatePlanner
from fwmigrate.conversion.checkpoint_to_palo_alto.planner import CheckPointToPaloAltoPlanner
from fwmigrate.conversion.contracts import AssembledOutput, ConversionDiagnostic, ConversionStatus
from fwmigrate.conversion.engine import ConversionEngine, _apply_options_patch, _project_evidence
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters
from fwmigrate.source_reporting.registry import source_reporters
from tests.conversion.checkpoint_to_fortigate.test_conversion import _cp_bundle
from tests.support.web import complete_checkpoint_scope

FIXTURES = Path(__file__).parents[1] / "fixtures"

SAMPLE_ASA = b"""\
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 192.0.2.1 255.255.255.0
!
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.10.10.1 255.255.255.0
!
object network WEB_SRV
 host 10.10.10.20
!
object service HTTPS_SVC
 service tcp destination eq 443
!
access-list OUTSIDE_IN extended permit tcp any object WEB_SRV eq 443
access-group OUTSIDE_IN in interface outside
"""

FG_VALID_MAPPINGS = {
    json.dumps(["root", "vdom", "root", "vsys"], separators=(",", ":")): "vsys1",
    json.dumps(["root", "vdom", "root", "virtual_router"], separators=(",", ":")): "default",
    json.dumps(["root", "interface", "lan", "target_interface"], separators=(",", ":")): "ethernet1/1",
    json.dumps(["root", "interface", "lan", "target_zone"], separators=(",", ":")): "trust",
    json.dumps(["root", "interface", "wan", "target_interface"], separators=(",", ":")): "ethernet1/2",
    json.dumps(["root", "interface", "wan", "target_zone"], separators=(",", ":")): "untrust",
    json.dumps(["root", "zone", "trust", "target_zone"], separators=(",", ":")): "trust",
    json.dumps(["root", "zone", "untrust", "target_zone"], separators=(",", ":")): "untrust",
}


@pytest.fixture(scope="module", autouse=True)
def _register():
    register_builtin_conversion_pairs()
    register_builtin_source_reporters()


def _entry(vendor: str, raw: bytes, name: str) -> AnalysisResult:
    analysis = source_reporters.get(vendor).analyze_source(raw.decode("utf-8", errors="replace"))
    return AnalysisResult(
        evidence_id=f"ev-{vendor}",
        source_digest=f"digest-{vendor}",
        source_name=name,
        source_vendor=vendor,
        analysis=analysis,
    )


def _assert_parity(incremental, clean) -> None:
    assert incremental.output.command_text == clean.output.command_text
    assert incremental.output.commands == clean.output.commands
    assert incremental.status == clean.status
    inc_items = [(i["key"], i["family"], i["status"], i["dependencies"]) for i in incremental.result["items"]]
    cln_items = [(i["key"], i["family"], i["status"], i["dependencies"]) for i in clean.result["items"]]
    assert inc_items == cln_items
    assert incremental.result["diagnostics"] == clean.result["diagnostics"]


def test_rebuilt_units_receive_distinct_generations():
    cache = ConversionCache()
    first = cache.next_generation()
    cache.clear_all()
    assert cache.next_generation() > first


def test_evidence_deduplicates_only_matching_affected_components():
    first = ConversionDiagnostic("VPN", "warning", "Gateway requires review", "vpn", "root", "branch",
                                 target_name="branch-ike")
    second = ConversionDiagnostic("VPN", "warning", "Gateway requires review", "vpn", "root", "branch",
                                  target_name="branch-tunnel")
    assembled = AssembledOutput(ConversionStatus.PARTIAL, (), (), (), (first, first, second))
    evidence = _project_evidence(assembled)
    assert [finding["target_name"] for finding in evidence["diagnostics"]] == ["branch-ike", "branch-tunnel"]


def test_nested_mapping_patch_and_none_removal_preserve_siblings():
    base = {"interface_map": {"port1": "ethernet1/1", "port2": "ethernet1/2"}, "vdom": "root"}
    updated, changed = _apply_options_patch(base, {"interface_map": {"port1": "ethernet1/9"}})
    assert changed and updated == {"interface_map": {"port1": "ethernet1/9", "port2": "ethernet1/2"}, "vdom": "root"}
    removed, changed2 = _apply_options_patch(updated, {"interface_map": {"port2": None}})
    assert changed2 and removed == {"interface_map": {"port1": "ethernet1/9"}, "vdom": "root"}
    assert base["interface_map"]["port2"] == "ethernet1/2"


def test_fortigate_to_panos_acceptance_patch_parity_and_export():
    raw = (FIXTURES / "fortigate" / "palo_alto_mvp.conf").read_bytes()
    entry = _entry("fortigate", raw, "palo_alto_mvp.conf")
    eng = ConversionEngine(cache=ConversionCache())

    s_addr_unmapped = eng.convert(entry, pair_id="fortigate_to_palo_alto", scope="addresses")
    assert s_addr_unmapped.status.value == "ready"
    assert s_addr_unmapped.output.commands
    vsys = next(m for m in s_addr_unmapped.result["mappings"] if m["key"] == next(iter(FG_VALID_MAPPINGS)))
    assert vsys["value"] == "vsys1" and vsys["status"] == "resolved"
    assert s_addr_unmapped.result["summary"]["pending_mappings"] == 0
    s_obj_unmapped = eng.convert(entry, pair_id="fortigate_to_palo_alto", scope="objects")
    assert "addresses" in s_obj_unmapped.last_reused_families

    # Full scope changes addresses scope_identity (with_vips vs no_vips)
    s_full_unmapped = eng.convert(entry, pair_id="fortigate_to_palo_alto", scope="full")
    assert "addresses" in s_full_unmapped.last_recomputed_families
    assert "services" in s_full_unmapped.last_reused_families
    assert s_full_unmapped.status.value in {"needs_input", "partial"}

    # Supply valid mappings via PATCH / update
    s_full = eng.update(
        s_full_unmapped.conversion_id,
        expected_revision=s_full_unmapped.revision,
        entry=entry,
        options=FG_VALID_MAPPINGS,
    )
    assert len(s_full.output.commands) > 0

    # Clean-rebuild parity check
    clean_full = ConversionEngine(cache=ConversionCache()).convert(
        entry, pair_id="fortigate_to_palo_alto", scope="full", options=FG_VALID_MAPPINGS
    )
    _assert_parity(s_full, clean_full)

    # Identical repeat skips finalize() via L4 output cache
    provider = eng.registry.get_pair("fortigate_to_palo_alto").load_provider()
    with patch.object(provider, "finalize", side_effect=AssertionError("L4 cache should skip finalize on identical repeat")):
        s_rep = eng.convert(entry, pair_id="fortigate_to_palo_alto", scope="full", options=FG_VALID_MAPPINGS)
    assert not s_rep.last_recomputed_families
    assert s_rep.output.command_text == s_full.output.command_text

    # Mapping removal & restoration
    wan_zone_key = json.dumps(["root", "interface", "wan", "target_zone"], separators=(",", ":"))
    s_removed = eng.update(
        s_full.conversion_id,
        expected_revision=s_full.revision,
        entry=entry,
        options={wan_zone_key: None},
    )
    assert "addresses" in s_removed.last_reused_families or "services" in s_removed.last_reused_families
    s_restored = eng.update(
        s_removed.conversion_id,
        expected_revision=s_removed.revision,
        entry=entry,
        options={wan_zone_key: "untrust"},
    )
    _assert_parity(s_restored, clean_full)

    # Scope reduction reuses services
    s_red = eng.update(s_restored.conversion_id, expected_revision=s_restored.revision, entry=entry, scope="objects")
    assert "services" in s_red.last_reused_families
    assert len(s_red.output.commands) > 0

    # Export requires exact revision and performs zero finalize
    with patch.object(provider, "finalize", side_effect=AssertionError("Export must not finalize")):
        exp = eng.export(s_full.conversion_id, expected_revision=s_red.revision, export_format="commands")
    assert exp.content
    with pytest.raises(Exception):
        eng.export(s_full.conversion_id, expected_revision=None, export_format="commands")
    with pytest.raises(Exception):
        eng.export(s_full.conversion_id, expected_revision=s_red.revision + 99, export_format="commands")


def test_palo_alto_to_fortigate_acceptance_patch_parity_and_export():
    raw = (FIXTURES / "palo_alto" / "fortigate_conversion.xml").read_bytes()
    entry = _entry("palo_alto", raw, "fortigate_conversion.xml")
    eng = ConversionEngine(cache=ConversionCache())

    eng.convert(entry, pair_id="palo_alto_to_fortigate", scope="addresses")
    s_full = eng.convert(entry, pair_id="palo_alto_to_fortigate", scope="full")
    assert "addresses" in s_full.last_reused_families
    assert len(s_full.output.commands) > 0

    assert any(m["mapping_path"] == ["interfaces", "ethernet1/1"] for m in s_full.result["mappings"])

    # Actual mapping PATCH: change interface mapping and verify unaffected units are reused
    s_patch = eng.update(
        s_full.conversion_id,
        expected_revision=s_full.revision,
        entry=entry,
        options={"interfaces": {"ethernet1/1": "port5"}},
    )
    assert "addresses" in s_patch.last_reused_families
    assert "services" in s_patch.last_reused_families
    assert "topology" in s_patch.last_recomputed_families
    assert s_patch.revision == s_full.revision + 1

    clean_patched = ConversionEngine(cache=ConversionCache()).convert(
        entry,
        pair_id="palo_alto_to_fortigate",
        scope="full",
        options={"interfaces": {"ethernet1/1": "port5"}},
    )
    _assert_parity(s_patch, clean_patched)

    # Remove override and restore parity with original clean conversion
    s_restored = eng.update(
        s_patch.conversion_id,
        expected_revision=s_patch.revision,
        entry=entry,
        options={"interfaces": {"ethernet1/1": None}},
    )
    s_rep = eng.convert(entry, pair_id="palo_alto_to_fortigate", scope="full")
    assert not s_rep.last_recomputed_families

    clean = ConversionEngine(cache=ConversionCache()).convert(entry, pair_id="palo_alto_to_fortigate", scope="full")
    _assert_parity(s_restored, clean)

    exp = eng.export(s_restored.conversion_id, expected_revision=s_restored.revision, export_format="commands")
    assert exp.content


@pytest.mark.parametrize("pair_id", ["cisco_asa_to_fortigate", "cisco_asa_to_palo_alto"])
def test_asa_pairs_acceptance_patch_parity_with_zero_legacy_planner_calls(pair_id: str):
    entry = _entry("cisco_asa", SAMPLE_ASA, "sample_asa.cfg")
    eng = ConversionEngine(cache=ConversionCache())
    mappings = (
        {"interface_mapping": {"inside": "port1", "outside": "port2"}}
        if pair_id == "cisco_asa_to_fortigate"
        else {
            "interface_mapping": {"inside": "ethernet1/1", "outside": "ethernet1/2"},
            "zone_mapping": {"inside": "trust", "outside": "untrust"},
        }
    )
    unmapped = eng.convert(entry, pair_id=pair_id, scope="full")
    assert any(m["mapping_path"] == ["interface_mapping", "inside"] for m in unmapped.result["mappings"])
    with (
        patch.object(af_conv, "plan_migration", side_effect=AssertionError("Legacy ASA-FG plan_migration called!")),
        patch.object(ap_conv, "plan_migration", side_effect=AssertionError("Legacy ASA-PAN plan_migration called!")),
    ):
        eng.convert(entry, pair_id=pair_id, scope="addresses", options=mappings)
        eng.convert(entry, pair_id=pair_id, scope="services", options=mappings)
        s_obj = eng.convert(entry, pair_id=pair_id, scope="objects", options=mappings)
        assert set(s_obj.last_reused_families) == {"addresses", "services"}
        s_full = eng.convert(entry, pair_id=pair_id, scope="full", options=mappings)
        assert "addresses" in s_full.last_reused_families
        assert "services" in s_full.last_reused_families
        assert s_full.status.value == "ready"
        assert len(s_full.output.commands) > 0
        assert any(m["mapping_path"] == ["interface_mapping", "inside"] and m["value"] for m in s_full.result["mappings"])

        # Mapping PATCH only recomputes policies, reuses addresses & services
        updated_port = "port9" if pair_id == "cisco_asa_to_fortigate" else "ethernet1/9"
        s_patch = eng.update(
            s_full.conversion_id,
            expected_revision=s_full.revision,
            entry=entry,
            options={"interface_mapping": {"inside": updated_port}},
        )
        assert "addresses" in s_patch.last_reused_families
        assert "services" in s_patch.last_reused_families
        assert "policies" in s_patch.last_recomputed_families
        assert any(updated_port in c for c in s_patch.output.commands)

        # Restore original mapping and verify parity with clean rebuild
        restored_port = "port1" if pair_id == "cisco_asa_to_fortigate" else "ethernet1/1"
        s_restored = eng.update(
            s_patch.conversion_id,
            expected_revision=s_patch.revision,
            entry=entry,
            options={"interface_mapping": {"inside": restored_port}},
        )
        clean = ConversionEngine(cache=ConversionCache()).convert(entry, pair_id=pair_id, scope="full", options=mappings)
        _assert_parity(s_restored, clean)

        s_rep = eng.convert(entry, pair_id=pair_id, scope="full", options=mappings)
        assert not s_rep.last_recomputed_families
        assert s_rep.output.command_text == s_restored.output.command_text

        exp = eng.export(s_restored.conversion_id, expected_revision=s_restored.revision, export_format="commands")
        assert exp.content


@pytest.mark.parametrize(
    "pair_id,mappings,target_key,patched_val,orig_val",
    [
        (
            "checkpoint_to_fortigate",
            {
                "policy_package": "Standard",
                "access_layer": "Network",
                "target_vdom": "root",
                "interface_mapping": {"eth0": "port1", "eth1": "port2"},
                "zone_mapping": {"eth0": "trust", "eth1": "untrust"},
            },
            "interface_mapping",
            {"eth0": "port9"},
            {"eth0": "port1"},
        ),
        (
            "checkpoint_to_palo_alto",
            {
                "policy_package": "Standard",
                "access_layer": "Network",
                "target_vsys": "vsys1",
                "interface_mapping": {"eth0": "ethernet1/1", "eth1": "ethernet1/2"},
                "zone_mapping": {"eth0": "trust", "eth1": "untrust"},
            },
            "interface_mapping",
            {"eth0": "ethernet1/9"},
            {"eth0": "ethernet1/1"},
        ),
    ],
)
def test_checkpoint_pairs_non_empty_native_output_patch_and_parity(
    pair_id: str,
    mappings: dict,
    target_key: str,
    patched_val: dict,
    orig_val: dict,
):
    raw = json.dumps(complete_checkpoint_scope(_cp_bundle())).encode("utf-8")
    entry = _entry("checkpoint", raw, "cp_bundle.json")
    eng = ConversionEngine(cache=ConversionCache())

    with (
        patch.object(CheckPointToFortiGatePlanner, "plan", side_effect=AssertionError("Legacy CP-FG planner.plan called!")),
        patch.object(CheckPointToPaloAltoPlanner, "plan", side_effect=AssertionError("Legacy CP-PAN planner.plan called!")),
    ):
        eng.convert(entry, pair_id=pair_id, scope="addresses", options=mappings)
        eng.convert(entry, pair_id=pair_id, scope="services", options=mappings)
        s_obj = eng.convert(entry, pair_id=pair_id, scope="objects", options=mappings)
        assert set(s_obj.last_reused_families) == {"addresses", "services"}
        assert len(s_obj.output.commands) > 0, f"Expected non-empty {pair_id} object commands, got {s_obj.status}"

        s_full = eng.convert(entry, pair_id=pair_id, scope="full", options=mappings)
        assert "addresses" in s_full.last_reused_families
        assert "services" in s_full.last_reused_families
        assert len(s_full.output.commands) > 0, f"Expected non-empty {pair_id} full commands, got {s_full.status}"
        assert any(m["key"] == "policy_package" and m["value"] == "Standard" for m in s_full.result["mappings"])
        assert any(m["key"] == "access_layer" and m["value"] == "Network" for m in s_full.result["mappings"])

        # Clean-rebuild parity check
        clean = ConversionEngine(cache=ConversionCache()).convert(entry, pair_id=pair_id, scope="full", options=mappings)
        _assert_parity(s_full, clean)

        # Mapping PATCH reuses addresses & services
        s_patch = eng.update(
            s_full.conversion_id,
            expected_revision=s_full.revision,
            entry=entry,
            options={target_key: patched_val},
        )
        assert "addresses" in s_patch.last_reused_families
        assert "services" in s_patch.last_reused_families

        # Restore mapping and verify parity with clean rebuild
        s_restored = eng.update(
            s_patch.conversion_id,
            expected_revision=s_patch.revision,
            entry=entry,
            options={target_key: orig_val},
        )
        _assert_parity(s_restored, clean)

        # Identical repeat hits L4 cache
        s_rep = eng.convert(entry, pair_id=pair_id, scope="full", options=mappings)
        assert not s_rep.last_recomputed_families
        assert s_rep.output.command_text == s_restored.output.command_text

        # Export bound to exact current revision
        exp = eng.export(s_restored.conversion_id, expected_revision=s_restored.revision, export_format="commands")
        assert exp.content
        with pytest.raises(Exception):
            eng.export(s_restored.conversion_id, expected_revision=s_restored.revision - 1, export_format="commands")


@pytest.mark.parametrize("pair_id,vendor,fixture", [
    ("fortigate_to_palo_alto", "fortigate", "fortigate/palo_alto_mvp.conf"),
    ("palo_alto_to_fortigate", "palo_alto", "palo_alto/fortigate_conversion.xml"),
    ("cisco_asa_to_fortigate", "cisco_asa", None),
    ("cisco_asa_to_palo_alto", "cisco_asa", None),
    ("checkpoint_to_fortigate", "checkpoint", None),
    ("checkpoint_to_palo_alto", "checkpoint", None),
])
def test_resolve_mapping_context_once_per_run(pair_id, vendor, fixture):
    if fixture:
        raw = (FIXTURES / fixture).read_bytes()
    elif vendor == "cisco_asa":
        raw = SAMPLE_ASA
    else:
        raw = json.dumps(complete_checkpoint_scope(_cp_bundle())).encode()
    entry = _entry(vendor, raw, "context-test")
    eng = ConversionEngine(cache=ConversionCache())
    provider = eng.registry.get_pair(pair_id).load_provider()
    with patch.object(provider, "resolve_context", wraps=provider.resolve_context) as resolver:
        first = eng.convert(entry, pair_id=pair_id, scope="objects")
        assert resolver.call_count == 1
        full = eng.update(first.conversion_id, expected_revision=first.revision, entry=entry, scope="full")
        assert resolver.call_count == 2
        same = eng.update(full.conversion_id, expected_revision=full.revision, entry=entry)
        assert same is full and resolver.call_count == 2
        with patch.object(provider, "finalize", side_effect=AssertionError("Warm output must skip finalization")):
            warm = eng.convert(entry, pair_id=pair_id, scope="full")
        assert resolver.call_count == 2 and not warm.last_recomputed_families
        eng.export(full.conversion_id, expected_revision=full.revision, export_format="report")
        assert resolver.call_count == 2


@pytest.mark.parametrize("pair_id,vendor,fixture", [
    ("fortigate_to_palo_alto", "fortigate", "fortigate/palo_alto_mvp.conf"),
    ("palo_alto_to_fortigate", "palo_alto", "palo_alto/fortigate_conversion.xml"),
    ("cisco_asa_to_fortigate", "cisco_asa", None),
    ("cisco_asa_to_palo_alto", "cisco_asa", None),
    ("checkpoint_to_fortigate", "checkpoint", None),
    ("checkpoint_to_palo_alto", "checkpoint", None),
])
def test_automatic_and_equivalent_explicit_mappings_match(pair_id, vendor, fixture):
    raw = ((FIXTURES / fixture).read_bytes() if fixture else SAMPLE_ASA if vendor == "cisco_asa"
           else json.dumps(complete_checkpoint_scope(_cp_bundle())).encode())
    entry = _entry(vendor, raw, "automatic-mapping-test")
    automatic = ConversionEngine().convert(entry, pair_id=pair_id)
    options = {}
    for field in automatic.result["mappings"]:
        if field["status"] != "resolved":
            continue
        path = field["mapping_path"] or [field["key"]]
        node = options
        for key in path[:-1]:
            node = node.setdefault(key, {})
        node[path[-1]] = field["value"]
    explicit = ConversionEngine().convert(entry, pair_id=pair_id, options=options)
    assert automatic.output.command_text == explicit.output.command_text
