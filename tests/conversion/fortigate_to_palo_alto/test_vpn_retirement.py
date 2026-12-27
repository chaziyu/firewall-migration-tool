"""FortiGate to PAN-OS VPN retirement and dependency safety."""
import json

import pytest

from fwmigrate.application.contracts import AnalysisResult
from fwmigrate.conversion.builtin import register_builtin_conversion_pairs
from fwmigrate.conversion.cache import ConversionCache
from fwmigrate.conversion.engine import ConversionEngine
from fwmigrate.conversion.fortigate_to_palo_alto import FortiGateToPaloAltoPlanner, PANMigrationOptions, PANMigrationStatus
from fwmigrate.conversion.fortigate_to_palo_alto.capabilities import CAPABILITIES
from fwmigrate.conversion.fortigate_to_palo_alto.rendering.renderer import PANSetRenderer
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

SOURCE = """
config system interface
 edit wan
  set type physical
  set ip 192.0.2.1 255.255.255.0
 next
 edit branch
  set type tunnel
  set interface wan
 next
 edit orphan
  set type tunnel
 next
end
config system zone
 edit mixed
  set interface wan branch
  set intrazone allow
 next
end
config vpn ipsec phase1-interface
 edit branch
  set interface wan
  set remote-gw 198.51.100.1
  set psksecret "SECRET_SENTINEL"
 next
 edit dynamic
  set type dynamic
 next
end
config vpn ipsec phase2-interface
 edit child
  set phase1name branch
 next
 edit missing
  set phase1name absent
 next
end
config router static
 edit 1
  set dst 203.0.113.0 255.255.255.0
  set device branch
 next
end
config firewall policy
 edit 10
  set name vpn-policy
  set srcintf mixed
  set dstintf branch
  set srcaddr all
  set dstaddr all
  set service ALL
  set action accept
  set schedule always
  set nat enable
 next
end
config firewall address
 edit independent
  set subnet 10.0.0.0 255.255.255.0
 next
end
"""

def mappings():
    return {
        json.dumps(["root", "vdom", "root", "vsys"], separators=(",", ":")): "vsys1",
        json.dumps(["root", "vdom", "root", "virtual_router"], separators=(",", ":")): "default",
        **{json.dumps(["root", "interface", name, field], separators=(",", ":")): value
           for name, target, zone in (("wan", "ethernet1/1", "outside"), ("branch", "tunnel.1", "vpn"),
                                      ("orphan", "ethernet1/2", "orphan"))
           for field, value in (("target_interface", target), ("target_zone", zone))},
        json.dumps(["root", "zone", "mixed", "target_zone"], separators=(",", ":")): "mixed",
    }


def test_retirement_is_scoped_and_blocks_dependencies_without_secret_export():
    analysis = FortiGateSourceReporter().analyze_source(SOURCE)
    source, derived = analysis.extracted.config, analysis.derived
    opts = PANMigrationOptions(
        vdoms={"root": {"vsys": "vsys1", "virtual_router": "default"}},
        interfaces={"root": {"wan": {"target_interface": "ethernet1/1", "target_zone": "outside"},
                             "branch": {"target_interface": "tunnel.1", "target_zone": "vpn"},
                             "orphan": {"target_interface": "ethernet1/2", "target_zone": "orphan"}}},
        zones={"root": {"mixed": {"target_zone": "mixed"}}},
    )
    plan = FortiGateToPaloAltoPlanner().plan(source, derived, opts, include_interface_zones=True)
    findings = [i.source for i in plan.issues if i.code.startswith("VPN_")]
    assert {(i.source_vdom, i.source_kind, i.source_name) for i in findings} == {
        ("root", "ipsec_phase1", "branch"), ("root", "ipsec_phase1", "dynamic"),
        ("root", "ipsec_phase2", "child"), ("root", "ipsec_phase2", "missing"),
    }
    assert next(i for i in plan.interfaces if i.source_name == "wan").status is PANMigrationStatus.SUPPORTED
    assert all(i.status is PANMigrationStatus.UNSUPPORTED for i in plan.interfaces if i.source_name in {"branch", "orphan"})
    assert all(i.status is not PANMigrationStatus.SUPPORTED for i in (*plan.zones, *plan.static_routes, *plan.security_rules, *plan.nat_rules))
    rendered = PANSetRenderer().render(plan)
    assert any("independent" in command for command in rendered.commands)
    assert not any("tunnel.1" in command or "ethernet1/2" in command or "crypto-profiles" in command
                   or "vpn-policy" in command for command in rendered.commands)
    assert "SECRET_SENTINEL" not in str(rendered.report) + str(rendered.commands)
    assert "198.51.100.1" not in str(rendered.report)
    assert "vpn" in {cap.family for cap in CAPABILITIES}

    register_builtin_conversion_pairs()
    entry = AnalysisResult(evidence_id="test", source_digest="vpn-retirement", source_name="test.conf",
                           source_vendor="fortigate", analysis=analysis)
    engine = ConversionEngine(cache=ConversionCache())
    full = engine.convert(entry, pair_id="fortigate_to_palo_alto", scope="full", options=mappings())
    assert full.status.value == "partial"
    assert len([d for d in full.result["diagnostics"] if d["code"].startswith("VPN_")]) == 3
    vpn_items = [item for item in full.result["items"] if item["family"] == "vpn"]
    assert {item["source_name"] for item in vpn_items} == {"branch", "dynamic", "missing"}
    assert all(item["status"] == "blocked" for item in vpn_items)
    branch_key = next(item["key"] for item in vpn_items if item["source_name"] == "branch")
    parent_finding = next(d for d in full.result["diagnostics"]
                          if d["source_name"] == "branch" and d["code"].startswith("VPN_"))
    assert branch_key in parent_finding["dependencies"]
    assert any(finding["item_key"] == branch_key
               and any(ref["source_name"] == "child" for ref in finding["affected_source_records"])
               for finding in full.output.report["vpn_findings"])
    assert not any("tunnel.1" in c or "ethernet1/2" in c or "crypto-profiles" in c for c in full.output.commands)
    assert "SECRET_SENTINEL" not in str(full.result) + str(full.output.commands)
    addresses = engine.convert(entry, pair_id="fortigate_to_palo_alto", scope="addresses",
                               options={next(iter(mappings())): "vsys1"})
    assert not any(d["code"].startswith("VPN_") for d in addresses.result["diagnostics"])
    assert any("independent" in c for c in addresses.output.commands)


@pytest.mark.parametrize("setting", ["existing_vpns", "vpn_parameters"])
def test_legacy_settings_are_rejected(setting):
    with pytest.raises(ValueError, match="Legacy VPN settings"):
        PANMigrationOptions(conversion_settings={setting: {}})


def test_no_vpn_has_no_retirement_finding():
    analysis = FortiGateSourceReporter().analyze_source("config firewall address\n edit a\n set subnet 192.0.2.0 255.255.255.0\n next\nend\n")
    plan = FortiGateToPaloAltoPlanner().plan(analysis.extracted.config, analysis.derived,
                                            PANMigrationOptions(vdoms={"root": {"vsys": "vsys1"}}))
    assert not any(i.code.startswith("VPN_") for i in plan.issues)


def test_wildcard_vip_uses_actual_consumers_and_verified_target_zones():
    from dataclasses import replace
    from fwmigrate.conversion.fortigate_to_palo_alto.models import (
        PANMigrationPlan, PlannedInterface, PlannedNATRule, PlannedZone,
    )
    from fwmigrate.conversion.fortigate_to_palo_alto.vpn_retirement import apply_vpn_retirement

    source_text = """
config system interface
 edit wan
  set type physical
 next
 edit lan
  set type physical
 next
 edit vpn
  set type tunnel
 next
end
config firewall vip
 edit external
  set extintf any
  set extip 198.51.100.10
  set mappedip 192.0.2.10
 next
end
config firewall policy
 edit 1
  set srcintf wan
  set dstintf lan
  set dstaddr external
 next
end
"""
    analysis = FortiGateSourceReporter().analyze_source(source_text)
    source, derived = analysis.extracted.config, analysis.derived
    supported = PANMigrationStatus.SUPPORTED
    interfaces = tuple(PlannedInterface(
        source_vdom="root", source_kind="interface", source_object_type="interface", source_name=name,
        target_name=f"ethernet1/{n}", target_vsys="vsys1", interface_family="ethernet",
        status=supported) for n, name in enumerate(("wan", "lan"), 1))
    zones = tuple(PlannedZone(
        source_vdom="root", source_kind="interface", source_object_type="zone", source_name=name,
        target_name=name, target_vsys="vsys1", interfaces=(f"ethernet1/{n}",),
        status=supported) for n, name in enumerate(("wan", "lan"), 1))
    vip = PlannedNATRule(source_vdom="root", source_kind="vip", source_object_type="nat_rule",
                        source_name="external", target_name="external", target_vsys="vsys1",
                        from_zones=("wan",), to_zones=("wan",), status=supported)
    plan = PANMigrationPlan(interfaces=interfaces, zones=zones, nat_rules=(vip,))
    assert apply_vpn_retirement(plan, source, derived).nat_rules == (vip,)

    # Unresolved target external zone cannot be exported; existing warnings
    # remain, but a blanket VPN warning adds no evidence.
    unresolved = replace(vip, status=PANMigrationStatus.MANUAL_REVIEW, to_zones=(),
                         warnings=("missing external zone",))
    assert apply_vpn_retirement(replace(plan, nat_rules=(unresolved,)), source, derived).nat_rules == (unresolved,)

    # A source wildcard policy, real VPN consumer, or ambiguous target zone
    # must stay held, even when the VIP uses an explicit external interface.
    for ingress in ("any", "vpn"):
        changed = FortiGateSourceReporter().analyze_source(
            source_text.replace("set srcintf wan", f"set srcintf {ingress}")
                       .replace("set extintf any", "set extintf wan"))
        held = apply_vpn_retirement(plan, changed.extracted.config, changed.derived).nat_rules[0]
        assert held.status is PANMigrationStatus.MANUAL_REVIEW
        assert any("VPN-dependent forwarding" in warning for warning in held.warnings)
    ambiguous = replace(plan, zones=(*zones, replace(zones[0], source_name="vpn")))
    assert apply_vpn_retirement(ambiguous, source, derived).nat_rules[0].status is PANMigrationStatus.MANUAL_REVIEW
