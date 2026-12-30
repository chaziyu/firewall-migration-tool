from io import BytesIO

from openpyxl import load_workbook
import pytest

from fwmigrate.conversion.fortigate_to_palo_alto import (
    FortiGateToPaloAltoPlanner,
    InterfaceMapping,
    PANMigrationOptions,
    PANMigrationStatus,
    VDOMMapping,
)
from fwmigrate.vendors.fortigate.derived import build_derived_views
from fwmigrate.vendors.fortigate.model.network.interface import FGInterface
from fwmigrate.vendors.fortigate.model.switching.managed_switch import FGManagedSwitch, FGManagedSwitchPort
from fwmigrate.vendors.fortigate.relationships.topology.managed_switches import build_managed_switch_topology
from fwmigrate.vendors.fortigate.relationships.references import ReferenceKind, build_reference_index
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
from fwmigrate.vendors.fortigate import parser as parser_module
from fwmigrate.vendors.fortigate import command_evaluator


SOURCE = '''#config-version=FG6H0E-7.2.9-FW-build1688-240813
config system interface
    edit "p1"
        set type physical
    next
    edit "p2"
        set type physical
    next
    edit "p3"
        set type physical
    next
    edit "p4"
        set type physical
    next
    edit "p5"
        set type physical
    next
    edit "p6"
        set type physical
    next
    edit "uplink-group"
        set type aggregate
        set member "p1" "p2"
        set lacp-mode active
        set lacp-speed fast
        set min-links 2
    next
    edit "core-mgmt"
        set type aggregate
        set member "p5" "p6"
        set min-links 3
        set fortilink enable
        set fortilink-split-interface enable
        set fortilink-neighbor-detect lldp
        set fortilink-backup-link 1
        set auto-auth-extension-device enable
    next
    edit "switch3"
        set type switch
        set fortilink enable
        set fortilink-neighbor-detect lldp
    next
    edit "users-vlan"
        set type vlan
        set interface "core-mgmt"
        set vlanid 100
    next
    edit "voice-vlan"
        set type vlan
        set interface "core-mgmt"
        set vlanid 200
    next
    edit "vlan100"
        set type vlan
        set interface "switch3"
        set vlanid 100
    next
    edit "custom-disabled"
        set type physical
        set fortilink disable
    next
end
config system interface
    edit "lan"
        set vdom "root"
        set type switch
    next
end
config system switch-interface
    edit "switch3"
        set vdom "root"
        set member "uplink-group" "p3"
        set intra-switch-policy explicit
    next
end
config vdom
    edit "root"
        config system virtual-switch
            edit "lan"
                config port
                    edit "p4"
                    next
                end
            next
        end
    next
end
config switch-controller managed-switch
    edit "SYNTHETIC-SWITCH-ID"
        set owner-vdom "root"
        set name "synthetic-access-switch"
        set sn "SYNTHETIC-SERIAL-A"
        config ports
            edit "port1"
                set type physical
                set port-owner "SYNTHETIC-SWITCH-ID"
                set port-number 1
                set fortilink-port 1
                set vlan "users-vlan"
                set allowed-vlans "users-vlan" "voice-vlan"
                set untagged-vlans "users-vlan"
                set trunk "access-trunk"
                set mclag-icl-port 1
            next
            edit "port2"
                set type physical
            next
            edit "port3"
                set type physical
            next
            edit "port7"
                set type physical
            next
            edit "access-trunk"
                set type trunk
                set members "port1" "port7"
            next
            edit "mclag-uplink"
                set type trunk
                set members "port2" "port3"
                set mclag enable
            next
            edit "icl-a"
                set type physical
                set isl-local-trunk-name "icl-bundle"
                set isl-peer-device-name "synthetic-switch-b"
                set isl-peer-device-sn "SYNTHETIC-SERIAL-B"
                set isl-peer-port-name "icl-b"
            next
        end
    next
    edit "SYNTHETIC-SWITCH-B-ID"
        set owner-vdom "root"
        set name "synthetic-switch-b"
        set sn "SYNTHETIC-SERIAL-B"
        config ports
            edit "port1"
                set type physical
            next
            edit "mclag-uplink"
                set type trunk
                set members "port1"
                set mclag enable
            next
            edit "icl-b"
                set type physical
                set isl-local-trunk-name "icl-bundle"
                set isl-peer-device-name "synthetic-access-switch"
                set isl-peer-device-sn "SYNTHETIC-SERIAL-A"
                set isl-peer-port-name "icl-a"
            next
        end
    next
end
config switch-controller fortilink-settings
    edit "settings1"
        set fortilink "core-mgmt"
        set inactive-timer 30
        set link-down-flush enable
        config nac-ports
            set onboarding-vlan "onboard"
            set lan-segment enabled
            set nac-lan-interface "lan-nac"
            set nac-segment-vlans "segment-a" "segment-b"
            set parent-key "synthetic-parent"
            set member-change 4
        end
    next
end
'''


def _analysis(source=SOURCE):
    return FortiGateSourceReporter().analyze_source(source)


def test_fortilink_and_lacp_fields_are_typed_and_membership_is_scoped():
    analysis = _analysis()
    by_name = {item.name: item for item in analysis.extracted.config.network.interfaces}
    fortilink = by_name["core-mgmt"]
    assert fortilink.fortilink == "enable"
    assert fortilink.fortilink_split_interface == "enable"
    assert fortilink.fortilink_neighbor_detect == "lldp"
    assert fortilink.fortilink_backup_link == 1
    assert fortilink.auto_auth_extension_device == "enable"
    aggregate = by_name["uplink-group"]
    assert (aggregate.lacp_mode, aggregate.lacp_speed, aggregate.min_links) == ("active", "fast", 2)
    assert not {"fortilink", "lacp-mode", "min-links"}.intersection(aggregate.raw_extra)

    topology = {(item.vdom, item.name): item for item in analysis.derived.topology.interfaces}
    assert topology[("root", "uplink-group")].members == ("p1", "p2")
    assert topology[("root", "uplink-group")].physical_interfaces == ("p1", "p2")
    assert topology[("root", "vlan100")].physical_interfaces == ("p1", "p2", "p3")
    assert topology[("root", "switch3")].kind == "software_switch"
    assert topology[("root", "switch3")].members == ("uplink-group", "p3")
    assert topology[("root", "switch3")].physical_interfaces == ("p1", "p2", "p3")
    assert topology[("root", "lan")].kind == "hardware_switch"
    assert topology[("root", "lan")].physical_interfaces == ("p4",)
    assert topology[("root", "core-mgmt")].fortilink == "enabled"
    assert topology[("root", "custom-disabled")].fortilink == "disabled"

    managed = analysis.extracted.config.switching.managed_switches[0]
    port = managed.ports[0]
    assert managed.owner_vdom == "root"
    assert port.port_name == "port1"
    assert port.vlan == "users-vlan"
    assert port.allowed_vlans == ["users-vlan", "voice-vlan"]
    assert port.trunk == "access-trunk"
    assert port.fortilink_port == 1
    assert port.mclag_icl_port == 1
    topology_ports = {
        (item.switch_id, item.port_name): item
        for item in analysis.derived.managed_switch_topology.ports
    }
    port_topology = topology_ports[("SYNTHETIC-SWITCH-ID", "port1")]
    vlan_relationships = {edge.relationship_type: edge for edge in port_topology.vlan_relationships}
    assert vlan_relationships["vlan_native"].resolution == "Resolved"
    assert vlan_relationships["vlan_native"].target_id == 'interface:["root","users-vlan"]'
    assert vlan_relationships["vlan_native"].target_vlan_id == 100
    assert vlan_relationships["vlan_native"].fortilink_interface == "core-mgmt"
    assert {edge.configured_name for edge in port_topology.vlan_relationships if edge.relationship_type == "vlan_allowed"} == {"users-vlan", "voice-vlan"}
    assert {edge.target_vlan_id for edge in port_topology.vlan_relationships if edge.relationship_type == "vlan_allowed"} == {100, 200}
    assert [edge.configured_name for edge in port_topology.vlan_relationships if edge.relationship_type == "vlan_untagged"] == ["users-vlan"]

    access_trunk = topology_ports[("SYNTHETIC-SWITCH-ID", "access-trunk")]
    assert len(access_trunk.trunk_members) == 2
    assert topology_ports[("SYNTHETIC-SWITCH-ID", "port1")].trunk_member_of == (access_trunk.identity,)
    assert topology_ports[("SYNTHETIC-SWITCH-ID", "port1")].identity != topology_ports[("SYNTHETIC-SWITCH-B-ID", "port1")].identity
    reference_index = build_reference_index(analysis.extracted.config)
    assert reference_index.get(ReferenceKind.MANAGED_SWITCH, vdom="root", name="SYNTHETIC-SWITCH-ID") is managed
    assert reference_index.get(
        ReferenceKind.MANAGED_SWITCH_PORT, vdom="root", name="SYNTHETIC-SWITCH-ID\x1fport1",
    ) is port
    mclag_a = topology_ports[("SYNTHETIC-SWITCH-ID", "mclag-uplink")]
    mclag_b = topology_ports[("SYNTHETIC-SWITCH-B-ID", "mclag-uplink")]
    assert mclag_a.mclag_peer_ids == (mclag_b.identity,)
    assert mclag_b.mclag_peer_ids == (mclag_a.identity,)
    mclag_edges = [edge for edge in analysis.derived.managed_switch_topology.edges if edge.relationship_type == "mclag_peer"]
    assert len(mclag_edges) == 2
    assert all(edge.resolution == "Resolved" and edge.operational_status == "Unknown" for edge in mclag_edges)
    isl_edge = next(edge for edge in analysis.derived.managed_switch_topology.edges if edge.relationship_type == "isl_peer")
    assert isl_edge.resolution == "Resolved source-reported peer"
    assert "not proof of an active cable" in isl_edge.evidence
    assert any(f.code == "FG-MCLAG-ICL-PEER-UNVERIFIED" for f in analysis.derived.managed_switch_topology.findings)
    icl_edge = next(edge for edge in analysis.derived.managed_switch_topology.edges
                    if edge.relationship_type == "mclag_icl_peer")
    assert icl_edge.target_id is None
    assert icl_edge.resolution == "Peer evidence insufficient"
    assert analysis.extracted.config.switching.fortilink_settings[0].fortilink == "core-mgmt"
    assert analysis.extracted.config.switching.fortilink_settings[0].inactive_timer == 30
    nac_ports = analysis.extracted.config.switching.fortilink_settings[0].nac_ports
    assert nac_ports is not None
    assert nac_ports.nac_segment_vlans == ["segment-a", "segment-b"]
    assert nac_ports.member_change == 4


def test_single_physical_and_non_split_multi_member_fortilinks_keep_explicit_membership():
    source = '''#config-version=FG6H0E-7.2.9-FW-build1688-240813
config system interface
    edit "port1"
        set type physical
    next
    edit "port2"
        set type physical
    next
    edit "port3"
        set type physical
    next
    edit "single-fortilink"
        set type physical
        set fortilink enable
    next
    edit "multi-fortilink"
        set type aggregate
        set member "port1" "port2" "port3"
        set fortilink enable
        set fortilink-split-interface disable
    next
    edit "fortilink"
        set type aggregate
        set fortilink enable
        set fortilink-split-interface disable
    next
    edit "ordinary-lag"
        set type aggregate
        set member "port1" "port2" "port3"
    next
end
'''
    analysis = _analysis(source)
    topology = {(item.vdom, item.name): item for item in analysis.derived.topology.interfaces}
    assert topology[("root", "single-fortilink")].fortilink == "enabled"
    assert topology[("root", "single-fortilink")].physical_interfaces == ("single-fortilink",)
    assert topology[("root", "multi-fortilink")].physical_interfaces == ("port1", "port2", "port3")
    assert topology[("root", "ordinary-lag")].fortilink == "unknown"
    assert topology[("root", "fortilink")].physical_interfaces == ()
    assert any("has no configured members" in reason for reason in topology[("root", "fortilink")].issues)
    assert not any("FG-FORTILINK-SPLIT-MEMBER-COUNT" in issue.message for issue in analysis.validation.issues)


def test_version_aware_split_rule_and_min_links_review_only_explicit_configuration():
    analysis = _analysis()
    findings = [item.message for item in analysis.validation.issues]
    assert any("FG-LAG-MIN-LINKS-EXCEEDS-MEMBERS" in item for item in findings)
    assert not any("FG-FORTILINK-SPLIT-MEMBER-COUNT" in item for item in findings)

    source = SOURCE.replace('set member "p5" "p6"', 'set member "p5"')
    changed = FortiGateSourceReporter().analyze_source(source)
    findings = [item.message for item in changed.validation.issues]
    assert any("FG-FORTILINK-SPLIT-MEMBER-COUNT" in item for item in findings)
    assert not any("operational link" in item.lower() and "failure" in item.lower() for item in findings)

    missing = SOURCE.replace('set member "p5" "p6"', 'set member "p5" "missing-port"')
    missing_analysis = FortiGateSourceReporter().analyze_source(missing)
    assert any("FG-FORTILINK-SPLIT-MEMBER-UNRESOLVED" in item.message for item in missing_analysis.validation.issues)


def test_topology_relationships_project_to_web_csv_rows_and_fast_full_excel():
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source(SOURCE)
    preview = reporter.build_preview(analysis)
    rows = preview["sections"]["interface_topology"]
    switch = next(item for item in rows if item["name"] == "switch3")
    assert switch["vdom"] == "root"
    assert switch["hierarchy_parent"] is None
    assert switch["relationship_type"] == "software_switch"
    assert switch["members"] == ["uplink-group", "p3"]
    assert switch["physical_interfaces"] == ["p1", "p2", "p3"]
    assert switch["fortilink_role"] == "enabled"
    managed_port = preview["sections"]["managed_switch_ports"][0]
    assert managed_port["switch_id"] == "SYNTHETIC-SWITCH-ID"
    assert managed_port["port_name"] == "port1"
    assert managed_port["configured_vlan"] == "users-vlan"
    assert managed_port["configured_trunk"] == "access-trunk"
    assert managed_port["mclag_icl_port"] == 1
    assert len(managed_port["vlan_relationships"]) == 4
    relation_rows = preview["sections"]["managed_switch_relationships"]
    native_edge = next(item for item in relation_rows if item["relationship_type"] == "vlan_native")
    assert native_edge["target_id"] == 'interface:["root","users-vlan"]'
    assert native_edge["target_vlan_id"] == 100
    assert any(item["relationship_type"] == "trunk_member" and item["resolution"] == "Resolved" for item in relation_rows)
    assert any(item["relationship_type"] == "mclag_peer" and item["resolution"] == "Resolved" for item in relation_rows)
    assert preview["sections"]["fortilink_settings"][0]["fortilink"] == "core-mgmt"
    assert preview["sections"]["fortilink_settings"][0]["fortilink_interface_resolution"] == "Resolved"
    port_topology = next(
        item for item in analysis.derived.managed_switch_topology.ports
        if item.switch_id == "SYNTHETIC-SWITCH-ID" and item.port_name == "port1"
    )

    for profile in ("fast", "full"):
        buffer = BytesIO()
        reporter.export_excel(analysis, buffer, profile=profile)
        workbook = load_workbook(buffer, read_only=True, data_only=True)
        sheet = workbook["Interfaces"]
        values = list(sheet.iter_rows(values_only=True))
        header_index, headers = next((index, row) for index, row in enumerate(values) if "Name" in row)
        row = next(item for item in values[header_index + 1:] if item[headers.index("Name")] == "switch3")
        assert row[headers.index("VDOM")] == "root"
        assert row[headers.index("Members")] == "uplink-group\np3"
        assert row[headers.index("Physical Interfaces")] == "p1\np2\np3"
        assert row[headers.index("FortiLink")] == "enable"
        workbook.close()

        buffer = BytesIO()
        reporter.export_excel(analysis, buffer, profile=profile)
        workbook = load_workbook(buffer, read_only=True, data_only=True)
        port_values = list(workbook["Managed Switch Ports"].iter_rows(values_only=True))
        port_header_index, port_headers = next((index, row) for index, row in enumerate(port_values) if "Switch ID" in row)
        port_row = next(item for item in port_values[port_header_index + 1:] if item[port_headers.index("Switch ID")] == "SYNTHETIC-SWITCH-ID")
        assert port_row[port_headers.index("Port")] == "port1"
        assert port_row[port_headers.index("VLAN")] == "users-vlan"
        assert port_row[port_headers.index("MCLAG ICL Port Evidence")] == 1
        assert port_row[port_headers.index("Topology Identity")] == port_topology.identity
        assert "interface:[\"root\",\"users-vlan\"]" in port_row[port_headers.index("VLAN Relationships")]
        relationship_values = list(workbook["Managed Switch Relationships"].iter_rows(values_only=True))
        relationship_header_index, relationship_headers = next((index, row) for index, row in enumerate(relationship_values) if "Relationship" in row)
        native_relationship = next(item for item in relationship_values[relationship_header_index + 1:] if item[relationship_headers.index("Relationship")] == "vlan_native")
        assert native_relationship[relationship_headers.index("Target Identity")] == 'interface:["root","users-vlan"]'
        assert native_relationship[relationship_headers.index("Target VLAN ID")] == 100
        settings_values = list(workbook["FortiLink Settings"].iter_rows(values_only=True))
        settings_header_index, settings_headers = next((index, row) for index, row in enumerate(settings_values) if "FortiLink Interface" in row)
        settings_row = settings_values[settings_header_index + 1]
        assert settings_row[settings_headers.index("FortiLink Interface")] == "core-mgmt"
        assert settings_row[settings_headers.index("Interface Resolution")] == "Resolved"
        assert settings_row[settings_headers.index("Onboarding VLAN")] == "onboard"
        workbook.close()


def test_conversion_keeps_generic_lag_and_blocks_fortilink_management_semantics():
    analysis = _analysis()
    interfaces = {
        "root": {
            "uplink-group": InterfaceMapping(target_interface="ae1"),
            "core-mgmt": InterfaceMapping(target_interface="ae2"),
            "p1": InterfaceMapping(target_interface="ethernet1/1"),
            "p2": InterfaceMapping(target_interface="ethernet1/2"),
            "p5": InterfaceMapping(target_interface="ethernet1/3"),
            "p6": InterfaceMapping(target_interface="ethernet1/4"),
        },
    }
    options = PANMigrationOptions(
        vdoms={"root": VDOMMapping(vsys="vsys1", virtual_router="vr1")},
        interfaces=interfaces,
    )
    plan = FortiGateToPaloAltoPlanner().plan(
        analysis.extracted.config, analysis.derived, options, include_interface_zones=True,
    )
    by_name = {item.source_name: item for item in plan.interfaces}
    assert by_name["uplink-group"].status == PANMigrationStatus.SUPPORTED
    assert by_name["uplink-group"].lacp_mode == "active"
    assert by_name["uplink-group"].aggregate_members == ("ethernet1/1", "ethernet1/2")
    assert by_name["core-mgmt"].status == PANMigrationStatus.MANUAL_REVIEW
    assert any("FortiLink switch-management semantics are unsupported" in warning for warning in by_name["core-mgmt"].warnings)


@pytest.mark.native
@pytest.mark.parity
def test_managed_switch_relationships_match_native_and_python_execution(monkeypatch):
    native = pytest.importorskip("fwmigrate.vendors.fortigate._fortigate_native")
    from fwmigrate.sanitization import secret_redaction
    from fwmigrate.analysis.objects import ip_match

    if parser_module._fortigate_native is None:
        pytest.skip("FortiGate native parser is not built in this environment")
    monkeypatch.setattr(parser_module, "_fortigate_native", native)
    monkeypatch.setattr(command_evaluator, "_NATIVE_EVALUATE_COMMANDS", native.evaluate_commands)
    native_result = _analysis()

    monkeypatch.setattr(parser_module, "_fortigate_native", None)
    monkeypatch.setattr(command_evaluator, "_NATIVE_EVALUATE_COMMANDS", None)
    python_result = _analysis()
    assert native_result.extracted.config == python_result.extracted.config
    assert native_result.extracted.source_metadata == python_result.extracted.source_metadata
    assert native_result.derived.topology == python_result.derived.topology
    assert native_result.derived.managed_switch_topology == python_result.derived.managed_switch_topology
    assert native_result.validation == python_result.validation

    reporter = FortiGateSourceReporter()
    assert reporter.build_preview(native_result) == reporter.build_preview(python_result)

    def workbook_semantics(analysis, profile):
        output = BytesIO()
        reporter.export_excel(analysis, output, profile=profile)
        workbook = load_workbook(output, read_only=True, data_only=True)
        normalized_sheets = []
        for sheet in workbook.worksheets:
            rows = []
            for row in sheet.iter_rows(values_only=True):
                values = tuple(row)
                if len(values) > 2 and values[1] == "Generated UTC":
                    values = (*values[:2], "<generated timestamp>", *values[3:])
                rows.append(values)
            normalized_sheets.append((sheet.title, tuple(rows)))
        workbook.close()
        return tuple(normalized_sheets)

    for profile in ("fast", "full"):
        native_excel = workbook_semantics(native_result, profile)
        python_excel = workbook_semantics(python_result, profile)
        assert native_excel == python_excel, f"{profile} Excel semantic content differs by parser path"

    # FastStreamWorkbook requires _fast_xlsx_native; verify non-native helpers still preserve semantics.
    monkeypatch.setattr(secret_redaction, "_sanitize_native", None)
    monkeypatch.setattr(ip_match, "_ip_native", None)
    for profile in ("fast", "full"):
        python_excel = workbook_semantics(python_result, profile)
        assert python_excel == workbook_semantics(native_result, profile), (
            f"{profile} Excel semantics changed when optional sanitization/IP helpers were disabled"
        )


def test_vlan_resolution_reports_missing_ambiguous_and_vdom_isolated_references():
    missing = _analysis(SOURCE.replace('set vlan "users-vlan"', 'set vlan "missing-vlan"', 1))
    missing_finding = next(
        item for item in missing.derived.managed_switch_topology.findings
        if item.code.startswith("FG-SWITCH-VLAN-REFERENCE-MISSING")
    )
    assert missing_finding.vdom == "root"
    assert missing_finding.switch_id == "SYNTHETIC-SWITCH-ID"

    config = _analysis().extracted.config.model_copy(deep=True)
    config.network.interfaces.append(FGInterface(
        name="users-vlan", vdom="root", type="vlan", interface="core-mgmt", vlanid=100,
    ))
    ambiguous = build_managed_switch_topology(config, build_reference_index(config))
    ambiguous_edge = next(
        edge for edge in ambiguous.edges
        if edge.relationship_type == "vlan_native" and edge.configured_name == "users-vlan"
    )
    assert ambiguous_edge.resolution == "Ambiguous"
    assert ambiguous_edge.target_id is None

    scoped = _analysis().extracted.config.model_copy(deep=True)
    scoped.switching.managed_switches.append(FGManagedSwitch(
        switch_id="GUEST-SWITCH", owner_vdom="guest", vdom="guest", name="guest-switch",
        ports=[FGManagedSwitchPort(port_name="port1", vlan="users-vlan")],
    ))
    scoped_topology = build_managed_switch_topology(scoped, build_reference_index(scoped))
    guest_vlan = next(
        edge for edge in scoped_topology.edges
        if edge.source_id == 'managed-switch-port:["guest","GUEST-SWITCH","port1"]'
        and edge.relationship_type == "vlan_native"
    )
    assert guest_vlan.resolution == "Missing"
    assert guest_vlan.target_id is None

    conflicting_scope = _analysis().extracted.config.model_copy(deep=True)
    vlan = next(item for item in conflicting_scope.network.interfaces if item.name == "users-vlan")
    vlan.interface = "p1"
    conflict_topology = build_managed_switch_topology(conflicting_scope, build_reference_index(conflicting_scope))
    fortilink_conflict = next(
        edge for edge in conflict_topology.edges
        if edge.relationship_type == "vlan_native" and edge.configured_name == "users-vlan"
    )
    assert fortilink_conflict.resolution == "FortiLink parent not explicitly identified"
    assert fortilink_conflict.target_id is None


def test_trunk_membership_conflicts_and_incomplete_mclag_are_review_findings():
    missing_member = _analysis(SOURCE.replace('set members "port2" "port3"', 'set members "port2" "missing-port"', 1))
    assert any(item.code == "FG-SWITCH-TRUNK-MISSING-MEMBER" for item in missing_member.derived.managed_switch_topology.findings)

    nested_trunk = _analysis(SOURCE.replace(
        'edit "access-trunk"\n                set type trunk\n                set members "port1" "port7"',
        'edit "access-trunk"\n                set type trunk\n                set members "port1" "mclag-uplink"',
        1,
    ))
    assert any(item.code == "FG-SWITCH-TRUNK-MEMBER-NONPHYSICAL"
               for item in nested_trunk.derived.managed_switch_topology.findings)

    config = _analysis().extracted.config.model_copy(deep=True)
    config.switching.managed_switches[0].ports.append(FGManagedSwitchPort(
        port_name="second-trunk", type="trunk", members=["port2"],
    ))
    conflict = build_managed_switch_topology(config, build_reference_index(config))
    assert any(item.code == "FG-SWITCH-TRUNK-MEMBER-CONFLICT" for item in conflict.findings)

    incomplete = _analysis().extracted.config.model_copy(deep=True)
    incomplete.switching.managed_switches = incomplete.switching.managed_switches[:1]
    incomplete_topology = build_managed_switch_topology(incomplete, build_reference_index(incomplete))
    assert any(item.code == "FG-MCLAG-PEER-UNVERIFIED" for item in incomplete_topology.findings)

    duplicate_trunk = _analysis().extracted.config.model_copy(deep=True)
    duplicate_trunk.switching.managed_switches[0].ports.append(FGManagedSwitchPort(
        port_name="mclag-uplink", type="trunk", mclag="enable",
    ))
    duplicate_topology = build_managed_switch_topology(
        duplicate_trunk, build_reference_index(duplicate_trunk),
    )
    assert any(item.code == "FG-MCLAG-TRUNK-AMBIGUOUS" for item in duplicate_topology.findings)
    assert not any(edge.resolution == "Resolved" for edge in duplicate_topology.edges
                   if edge.relationship_type == "mclag_peer")

    oversized_mclag = _analysis().extracted.config.model_copy(deep=True)
    third_switch = oversized_mclag.switching.managed_switches[1].model_copy(deep=True)
    third_switch.switch_id = "SYNTHETIC-SWITCH-C-ID"
    oversized_mclag.switching.managed_switches.append(third_switch)
    oversized_topology = build_managed_switch_topology(
        oversized_mclag, build_reference_index(oversized_mclag),
    )
    assert any(item.code == "FG-MCLAG-PEER-AMBIGUOUS" for item in oversized_topology.findings)
    assert not any(edge.target_id for edge in oversized_topology.edges
                   if edge.relationship_type == "mclag_peer")

    derived = build_derived_views(incomplete)
    validation = FortiGateSourceReporter().analyze_source(SOURCE.replace('set members "port1"\n                set mclag enable', 'set members "missing-port"\n                set mclag enable'))
    assert any(issue.domain == "managed_switch_topology" for issue in validation.validation.issues)
    assert any(issue.code == "FG-MCLAG-PEER-UNVERIFIED" for issue in FortiGateToPaloAltoPlanner().plan(
        incomplete, derived, PANMigrationOptions(),
    ).issues)


def test_managed_switch_topology_is_empty_when_switch_inventory_is_absent():
    config = _analysis().extracted.config.model_copy(deep=True)
    config.switching.managed_switches = []
    topology = build_managed_switch_topology(config, build_reference_index(config))
    assert topology.ports == ()
    assert topology.edges == ()
    assert topology.findings == ()


def test_conflicting_explicit_isl_peer_name_and_serial_remain_unresolved():
    source = SOURCE.replace(
        'set isl-peer-device-sn "SYNTHETIC-SERIAL-B"',
        'set isl-peer-device-sn "WRONG-SYNTHETIC-SERIAL"',
        1,
    )
    topology = _analysis(source).derived.managed_switch_topology
    edge = next(item for item in topology.edges
                if item.relationship_type == "isl_peer" and item.configured_name == "icl-b")
    assert edge.resolution == "Conflicting peer identity"
    assert edge.target_id is None
    assert any(item.code == "FG-ISL-PEER-CONFLICTING-PEER-IDENTITY" for item in topology.findings)



def test_fortios_72_omitted_split_default_does_not_generate_unknown_warning():
    source = SOURCE.replace("        set fortilink-split-interface enable\n", "")
    analysis = FortiGateSourceReporter().analyze_source(source)
    assert not any("FG-FORTILINK-SPLIT-UNKNOWN" in item.message and item.object_name == "core-mgmt"
                   for item in analysis.validation.issues)
    invalid = FortiGateSourceReporter().analyze_source(source.replace('set member "p5" "p6"', 'set member "p5"'))
    assert any("FG-FORTILINK-SPLIT-MEMBER-COUNT" in item.message for item in invalid.validation.issues)


def test_fortilink_unset_malformed_version_and_scope_stay_distinct():
    # 1. Explicitly unset split-interface on 7.2 must not infer enable default.
    unset_source = SOURCE.replace(
        "        set fortilink-split-interface enable\n",
        "        unset fortilink-split-interface\n",
    )
    unset_analysis = FortiGateSourceReporter().analyze_source(unset_source)
    assert any("FG-FORTILINK-SPLIT-UNKNOWN" in item.message and item.object_name == "core-mgmt"
               for item in unset_analysis.validation.issues)

    # 2. Malformed raw_extra on 7.2 must not infer enable default.
    config = _analysis().extracted.config.model_copy(deep=True)
    core = next(i for i in config.network.interfaces if i.name == "core-mgmt")
    core.fortilink_split_interface = None
    core.raw_extra["unparsed_fortilink_split_interface"] = "maybe"
    derived = build_derived_views(config)
    from fwmigrate.vendors.fortigate.validation.validator import validate_config
    malformed_result = validate_config(config, derived=derived)
    assert any("FG-FORTILINK-SPLIT-UNKNOWN" in item.message and item.object_name == "core-mgmt"
               for item in malformed_result.issues)

    # 3. FortiOS 7.4 with omitted split-interface does not guess 7.2 default.
    source_74 = SOURCE.replace("FG6H0E-7.2.9-", "FG6H0E-7.4.6-").replace(
        "        set fortilink-split-interface enable\n", ""
    )
    analysis_74 = FortiGateSourceReporter().analyze_source(source_74)
    assert any("FG-FORTILINK-SPLIT-UNKNOWN" in item.message and item.object_name == "core-mgmt"
               for item in analysis_74.validation.issues)

    # 4. Unknown version with explicit split-interface reports version-unknown.
    source_unknown = SOURCE.replace("#config-version=FG6H0E-7.2.9-FW-build1688-240813\n", "")
    analysis_unknown = FortiGateSourceReporter().analyze_source(source_unknown)
    assert any("FG-FORTILINK-SPLIT-VERSION-UNKNOWN" in item.message and item.object_name == "core-mgmt"
               for item in analysis_unknown.validation.issues)

    # 5. Same-name physical interface in another VDOM does not satisfy member resolution.
    base_analysis = _analysis()
    cross_vdom_config = base_analysis.extracted.config.model_copy(deep=True)
    p6 = next(i for i in cross_vdom_config.network.interfaces if i.name == "p6")
    p6.vdom = "other"
    cross_derived = build_derived_views(cross_vdom_config, source_metadata=base_analysis.extracted.source_metadata)
    cross_result = validate_config(cross_vdom_config, derived=cross_derived)
    assert any("FG-FORTILINK-SPLIT-MEMBER-UNRESOLVED" in item.message and item.object_name == "core-mgmt"
               for item in cross_result.issues)
