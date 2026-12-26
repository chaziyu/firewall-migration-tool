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
from fwmigrate.conversion.contracts import UnitResult
from fwmigrate.conversion.engine import ConversionEngine, _apply_mapping_patch, _unit_output_fingerprint
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters
from fwmigrate.source_reporting.registry import source_reporters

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

SAMPLE_CHECKPOINT = json.dumps({
    "format": "checkpoint_r81_api_export",
    "objects": [
        {"uid": "h1", "name": "web_host", "type": "host", "ipv4-address": "10.20.30.40"},
        {"uid": "s1", "name": "https_custom", "type": "service-tcp", "port": "8443"},
    ],
    "gateways": [{"uid": "gw1", "name": "gw-main", "type": "simple-gateway"}],
    "packages": [{"uid": "pkg1", "name": "Standard", "access-layers": [{"uid": "lay1", "name": "Network"}]}],
    "access_rulebases": [{
        "uid": "lay1",
        "name": "Network",
        "rulebase": [{
            "uid": "r1",
            "type": "access-rule",
            "name": "Allow Web",
            "source": ["any"],
            "destination": ["h1"],
            "service": ["s1"],
            "action": "Accept",
            "enabled": True,
        }],
    }],
}).encode("utf-8")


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


def test_same_count_different_payload_changes_output_fingerprint():
    u1 = UnitResult(family="addresses", payload={"items": [{"name": "alpha", "ip": "10.0.0.1"}]}, report_fragment={"count": 1})
    u2 = UnitResult(family="addresses", payload={"items": [{"name": "beta", "ip": "10.0.0.2"}]}, report_fragment={"count": 1})
    assert _unit_output_fingerprint(u1) != _unit_output_fingerprint(u2)


def test_nested_mapping_patch_and_none_removal_preserve_siblings():
    base = {"interface_map": {"port1": "ethernet1/1", "port2": "ethernet1/2"}, "vdom": "root"}
    updated, changed = _apply_mapping_patch(base, {"interface_map": {"port1": "ethernet1/9"}})
    assert changed and updated == {"interface_map": {"port1": "ethernet1/9", "port2": "ethernet1/2"}, "vdom": "root"}
    removed, changed2 = _apply_mapping_patch(updated, {"interface_map": {"port2": None}})
    assert changed2 and removed == {"interface_map": {"port1": "ethernet1/9"}, "vdom": "root"}
    assert base["interface_map"]["port2"] == "ethernet1/2"


def test_fortigate_to_panos_scope_identity_and_l4_finalize_reuse():
    raw = (FIXTURES / "fortigate" / "palo_alto_mvp.conf").read_bytes()
    entry = _entry("fortigate", raw, "palo_alto_mvp.conf")
    eng = ConversionEngine(cache=ConversionCache())

    s_addr_unmapped = eng.convert(entry, pair_id="fortigate_to_palo_alto", scope="addresses")
    assert s_addr_unmapped.status.value == "needs_input"
    s_obj_unmapped = eng.convert(entry, pair_id="fortigate_to_palo_alto", scope="objects")
    assert "addresses" in s_obj_unmapped.last_reused_families

    s_full_unmapped = eng.convert(entry, pair_id="fortigate_to_palo_alto", scope="full")
    # addresses uses with_vips in full vs no_vips in addresses/objects
    assert "addresses" in s_full_unmapped.last_recomputed_families
    assert "services" in s_full_unmapped.last_reused_families
    assert s_full_unmapped.status.value in {"needs_input", "partial"}

    # Supply explicit mappings matching palo_alto_mvp_mapping.yaml via JSON decision keys.
    fg_mappings = {
        json.dumps(["root", "vdom", "root", "vsys"], separators=(",", ":")): "vsys1",
        json.dumps(["root", "vdom", "root", "virtual_router"], separators=(",", ":")): "default",
        json.dumps(["root", "interface", "lan", "target_interface"], separators=(",", ":")): "ethernet1/1",
        json.dumps(["root", "interface", "lan", "target_zone"], separators=(",", ":")): "trust",
        json.dumps(["root", "interface", "wan", "target_interface"], separators=(",", ":")): "ethernet1/2",
        json.dumps(["root", "interface", "wan", "target_zone"], separators=(",", ":")): "untrust",
        json.dumps(["root", "zone", "trust", "target_zone"], separators=(",", ":")): "trust",
        json.dumps(["root", "zone", "untrust", "target_zone"], separators=(",", ":")): "untrust",
    }
    s_addr = eng.convert(entry, pair_id="fortigate_to_palo_alto", scope="addresses", mappings=fg_mappings)
    assert len(s_addr.output.commands) > 0, f"Expected non-empty PAN-OS address commands, got {s_addr.status}"
    s_full = eng.convert(entry, pair_id="fortigate_to_palo_alto", scope="full", mappings=fg_mappings)
    assert len(s_full.output.commands) > 0, f"Expected non-empty PAN-OS commands, got status={s_full.status}"

    provider = eng.registry.get_pair("fortigate_to_palo_alto").load_provider()
    with patch.object(provider, "finalize", side_effect=AssertionError("L4 cache should skip finalize on identical repeat")):
        s_rep = eng.convert(entry, pair_id="fortigate_to_palo_alto", scope="full", mappings=fg_mappings)
    assert not s_rep.last_recomputed_families
    assert s_rep.output.command_sha256 == s_full.output.command_sha256

    exp = eng.export(s_full.conversion_id, expected_revision=s_full.revision, export_format="commands")
    assert exp.content
    with pytest.raises(Exception):
        eng.export(s_full.conversion_id, expected_revision=None, export_format="commands")
    with pytest.raises(Exception):
        eng.export(s_full.conversion_id, expected_revision=s_full.revision + 99, export_format="commands")


def test_palo_alto_to_fortigate_produces_native_commands_and_reuses_units():
    raw = (FIXTURES / "palo_alto" / "fortigate_conversion.xml").read_bytes()
    entry = _entry("palo_alto", raw, "fortigate_conversion.xml")
    eng = ConversionEngine(cache=ConversionCache())

    eng.convert(entry, pair_id="palo_alto_to_fortigate", scope="addresses")
    s_full = eng.convert(entry, pair_id="palo_alto_to_fortigate", scope="full")
    assert "addresses" in s_full.last_reused_families
    assert len(s_full.output.commands) > 0

    s_rep = eng.convert(entry, pair_id="palo_alto_to_fortigate", scope="full")
    assert not s_rep.last_recomputed_families

    clean = ConversionEngine(cache=ConversionCache()).convert(entry, pair_id="palo_alto_to_fortigate", scope="full")
    assert s_full.output.command_sha256 == clean.output.command_sha256


@pytest.mark.parametrize("pair_id", ["cisco_asa_to_fortigate", "cisco_asa_to_palo_alto"])
def test_asa_pairs_produce_ready_native_output_with_zero_legacy_planner_calls(pair_id: str):
    entry = _entry("cisco_asa", SAMPLE_ASA, "sample_asa.cfg")
    eng = ConversionEngine(cache=ConversionCache())
    with (
        patch.object(af_conv, "plan_migration", side_effect=AssertionError("Legacy ASA-FG plan_migration called!")),
        patch.object(ap_conv, "plan_migration", side_effect=AssertionError("Legacy ASA-PAN plan_migration called!")),
    ):
        eng.convert(entry, pair_id=pair_id, scope="addresses")
        eng.convert(entry, pair_id=pair_id, scope="services")
        s_obj = eng.convert(entry, pair_id=pair_id, scope="objects")
        assert set(s_obj.last_reused_families) == {"addresses", "services"}
        s_full = eng.convert(entry, pair_id=pair_id, scope="full")
        assert "addresses" in s_full.last_reused_families
        assert "services" in s_full.last_reused_families
        assert s_full.status.value == "ready"
        assert len(s_full.output.commands) > 0

        s_rep = eng.convert(entry, pair_id=pair_id, scope="full")
        assert not s_rep.last_recomputed_families
        assert s_rep.output.command_sha256 == s_full.output.command_sha256

        clean = ConversionEngine(cache=ConversionCache()).convert(entry, pair_id=pair_id, scope="full")
        assert s_full.output.command_sha256 == clean.output.command_sha256


@pytest.mark.parametrize("pair_id", ["checkpoint_to_fortigate", "checkpoint_to_palo_alto"])
def test_checkpoint_pairs_use_scoped_handlers_with_zero_legacy_planner_calls(pair_id: str):
    entry = _entry("checkpoint", SAMPLE_CHECKPOINT, "sample_cp.json")
    eng = ConversionEngine(cache=ConversionCache())
    with (
        patch.object(CheckPointToFortiGatePlanner, "plan", side_effect=AssertionError("Legacy CP-FG planner.plan called!")),
        patch.object(CheckPointToPaloAltoPlanner, "plan", side_effect=AssertionError("Legacy CP-PAN planner.plan called!")),
    ):
        eng.convert(entry, pair_id=pair_id, scope="addresses")
        eng.convert(entry, pair_id=pair_id, scope="services")
        s_obj = eng.convert(entry, pair_id=pair_id, scope="objects")
        assert set(s_obj.last_reused_families) == {"addresses", "services"}
        s_full = eng.convert(entry, pair_id=pair_id, scope="full")
        assert "addresses" in s_full.last_reused_families
        assert "services" in s_full.last_reused_families
        s_rep = eng.convert(entry, pair_id=pair_id, scope="full")
        assert not s_rep.last_recomputed_families
