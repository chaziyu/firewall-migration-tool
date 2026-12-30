"""Regression coverage for effective mappings and source-evidence boundaries."""
from types import SimpleNamespace

from fwmigrate.conversion.dependencies import key_matches_capability
from fwmigrate.conversion.fortigate_to_palo_alto.capabilities import CAPABILITIES, _options_from_ctx
from fwmigrate.conversion.fortigate_to_palo_alto.decisions import build_decision_set, make_decision_key
from fwmigrate.conversion.fortigate_to_palo_alto.requirements import build_mapping_requirements
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter


SOURCE = """config system interface
 edit port1
  set type physical
  set ip 192.0.2.1 255.255.255.0
 next
 edit vlan100
  set interface port1
  set vlanid 100
  set ip 198.51.100.1 255.255.255.0
 next
end
config firewall policy
 edit 1
  set srcintf vlan100
  set dstintf port1
  set srcaddr all
  set dstaddr all
  set action accept
  set schedule always
  set service HTTPS
 next
end
"""


def test_effective_vsys_reaches_all_vsys_consumers_and_cache_inputs():
    source = FortiGateSourceReporter().analyze_source(SOURCE)
    config, derived = source.extracted.config, source.derived
    requirements = build_mapping_requirements(config, derived)
    decisions = build_decision_set(config, derived, requirements)
    key = make_decision_key("root", "vdom", "root", "vsys")
    for cap in CAPABILITIES:
        assert key_matches_capability(key, cap), cap.family
        options = _options_from_ctx(SimpleNamespace(
            resolved=(decisions, {}, {}, ()), family=cap.family, options={}))
        assert options.vdoms["root"].vsys == "vsys1", cap.family
    nat = next(cap for cap in CAPABILITIES if cap.family == "nat")
    assert key_matches_capability(make_decision_key("root", "vdom", "root", "virtual_router"), nat)


def test_vlan_and_dedicated_zone_resolve_from_effective_parent():
    source = FortiGateSourceReporter().analyze_source(SOURCE)
    config, derived = source.extracted.config, source.derived
    requirements = build_mapping_requirements(config, derived)
    decisions = build_decision_set(config, derived, requirements)
    mappings = decisions.to_options().interfaces["root"]
    assert mappings["port1"].target_interface == "ethernet1/1"
    assert mappings["vlan100"].target_interface == "ethernet1/1.100"
    assert mappings["port1"].target_zone == "port1"
    assert mappings["vlan100"].target_zone == "vlan100"
    override = {make_decision_key("root", "interface", "port1", "target_interface"): "ethernet1/5"}
    changed = build_decision_set(config, derived, requirements, mappings=override)
    assert changed.to_options().interfaces["root"]["vlan100"].target_interface == "ethernet1/5.100"


def test_explicit_zone_rename_propagates_to_member_mapping():
    source = FortiGateSourceReporter().analyze_source(SOURCE + """
config system zone
 edit inside
  set interface vlan100
 next
end
""")
    config, derived = source.extracted.config, source.derived
    requirements = build_mapping_requirements(config, derived)
    override = {make_decision_key("root", "zone", "inside", "target_zone"): "target-inside"}
    decisions = build_decision_set(config, derived, requirements, mappings=override)
    assert decisions.to_options().interfaces["root"]["vlan100"].target_zone == "target-inside"


def test_provisional_physical_allocation_reserves_existing_ports():
    source = FortiGateSourceReporter().analyze_source(SOURCE.replace("port1", "wan1"))
    config, derived = source.extracted.config, source.derived
    requirements = build_mapping_requirements(config, derived)
    opts = build_decision_set(config, derived, requirements).to_options()
    assert opts.interfaces["root"]["wan1"].target_interface == "ethernet1/1"
    assert opts.interfaces["root"]["vlan100"].target_interface == "ethernet1/1.100"
    assert opts.interfaces["root"]["wan1"].target_zone == "wan1"


def test_management_access_is_not_a_forwarding_dependency():
    from fwmigrate.conversion.fortigate_to_palo_alto.planning.interfaces import plan_interfaces, MANAGEMENT_ACCESS_OMITTED
    from fwmigrate.conversion.fortigate_to_palo_alto.models import PANMigrationStatus

    source = FortiGateSourceReporter().analyze_source(SOURCE.replace("set type physical", "set type physical\n  set allowaccess ping https"))
    config, derived = source.extracted.config, source.derived
    options = build_decision_set(config, derived, build_mapping_requirements(config, derived)).to_options()
    interface = next(i for i in plan_interfaces(config, options) if i.source_name == "port1")
    assert interface.status is PANMigrationStatus.SUPPORTED
    assert interface.management_profile is None
    assert any(w.startswith(MANAGEMENT_ACCESS_OMITTED) for w in interface.warnings)


def test_secondary_ip_management_is_held_without_holding_addressing():
    from fwmigrate.conversion.fortigate_to_palo_alto import PANMigrationOptions
    from fwmigrate.conversion.fortigate_to_palo_alto.models import PANMigrationStatus
    from fwmigrate.conversion.fortigate_to_palo_alto.planning.interfaces import plan_interfaces, MANAGEMENT_ACCESS_OMITTED
    from fwmigrate.vendors.fortigate.model.network.interface import FGInterface, FGInterfaceSecondaryIP
    from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
    source = FortiGateConfig(network={"interfaces": [FGInterface(name="wan1", type="physical",
        ip="192.0.2.1 255.255.255.0", allowaccess=["ping"],
        raw_extra={"secondary-IP": "enable"},
        secondary_ips=[FGInterfaceSecondaryIP(id=1, ip="198.51.100.1 255.255.255.0", allowaccess=["https"])])]})
    options = PANMigrationOptions(vdoms={"root": {"vsys": "vsys1", "virtual_router": "default"}},
        interfaces={"root": {"wan1": {"target_interface": "ethernet1/1"}}},
        conversion_settings={"management_profiles": {"root/wan1": "reviewed-profile"}})
    item = plan_interfaces(source, options)[0]
    assert item.status is PANMigrationStatus.SUPPORTED
    assert item.ipv4_addresses == ("192.0.2.1/24", "198.51.100.1/24")
    assert item.management_profile is None
    assert any(w.startswith(MANAGEMENT_ACCESS_OMITTED) and "secondary" in w for w in item.warnings)
    source.network.interfaces[0].secondary_ips[0].ha_priority = 5
    assert plan_interfaces(source, options)[0].status is PANMigrationStatus.MANUAL_REVIEW


def test_unknown_interface_settings_remain_blocking_and_identified():
    from fwmigrate.conversion.fortigate_to_palo_alto import PANMigrationOptions
    from fwmigrate.conversion.fortigate_to_palo_alto.planning.interfaces import plan_interfaces
    from fwmigrate.vendors.fortigate.model.network.interface import FGInterface
    from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
    source = FortiGateConfig(network={"interfaces": [FGInterface(name="port2", type="physical", raw_extra={"src-check": "disable"})]})
    opts = PANMigrationOptions(vdoms={"root": {"vsys": "vsys1", "virtual_router": "default"}},
        interfaces={"root": {"port2": {"target_interface": "ethernet1/2"}}})
    item = plan_interfaces(source, opts)[0]
    assert item.status.value == "MANUAL_REVIEW"
    assert any("unsupported source fields: src-check" in w for w in item.warnings)


def test_telemetry_is_completion_evidence_not_forwarding_blocker():
    from fwmigrate.conversion.fortigate_to_palo_alto import PANMigrationOptions
    from fwmigrate.conversion.fortigate_to_palo_alto.planning.interfaces import plan_interfaces, TELEMETRY_OMITTED
    from fwmigrate.vendors.fortigate.model.network.interface import FGInterface
    from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
    source = FortiGateConfig(network={"interfaces": [FGInterface(name="port2", type="physical",
        ip="192.0.2.1 255.255.255.0", netflow_sampler="both",
        raw_extra={"netflow-sampler": "both", "polling-interval": 20,
                   "sample-rate": 1000, "sflow-sampler": "enable"})]})
    opts = PANMigrationOptions(vdoms={"root": {"vsys": "vsys1", "virtual_router": "default"}},
        interfaces={"root": {"port2": {"target_interface": "ethernet1/2"}}})
    item = plan_interfaces(source, opts)[0]
    assert item.status.value == "SUPPORTED"
    assert any(w.startswith(TELEMETRY_OMITTED) and "sample-rate" in w for w in item.warnings)
    source.network.interfaces[0].raw_extra["src-check"] = "disable"
    assert plan_interfaces(source, opts)[0].status.value == "MANUAL_REVIEW"


def test_shared_diagnostics_preserve_exact_affected_item_keys():
    from fwmigrate.conversion.contracts import ConversionDiagnostic
    from fwmigrate.conversion.fortigate_to_palo_alto.capabilities import _consolidate_diagnostics
    from dataclasses import replace
    a = SimpleNamespace(family="policies", source_scope="root", source_name="a", key="a-key")
    b = SimpleNamespace(family="policies", source_scope="root", source_name="b", key="b-key")
    finding = ConversionDiagnostic("TEST", "warning", "Shared blocker", "policies", "a", "root")
    rows = _consolidate_diagnostics([a,b], [finding, replace(finding, source_name="b")])
    assert len(rows) == 1
    assert rows[0].dependencies == ("a-key", "b-key")
    assert rows[0].source_name == ""
    assert len(_consolidate_diagnostics([a,b], [finding, replace(finding, source_name="b", message="Different")])) == 2
