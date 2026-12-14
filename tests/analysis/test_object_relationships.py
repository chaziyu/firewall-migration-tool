from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter


def test_fortigate_group_relationships_use_vdom_reference_index():
    source = """config firewall address
    edit "SERVER"
        set subnet 192.0.2.10 255.255.255.255
    next
    end
    config firewall addrgrp
    edit "SERVERS"
        set member "SERVER" "MISSING"
    next
    end
    """
    analysis = FortiGateSourceReporter().analyze_source(source)
    row = FortiGateSourceReporter().build_preview(analysis)["sections"]["address_groups"][0]
    assert row["configured_member_count"] == 2
    assert row["resolved_member_count"] == 1
    assert row["unresolved_member_count"] == 1
    assert [item["resolution_status"] for item in row["relationship_members"]] == ["resolved", "unresolved"]
    assert row["relationship_members"][0]["target_object_id"]


def test_fortigate_address_inspector_projects_scoped_policy_references():
    source = """config firewall address
    edit "SERVER"
        set subnet 192.0.2.10 255.255.255.255
    next
    end
    config firewall policy
    edit 7
        set srcaddr "SERVER"
    next
    end
    """
    preview = FortiGateSourceReporter().build_preview(FortiGateSourceReporter().analyze_source(source))
    address = preview["sections"]["addresses"][0]
    reference = address["incoming_references"][0]
    policy = preview["sections"]["policies"][0]
    assert reference["reference_type"] == "policy_source"
    assert reference["source_object_id"] == policy["object_id"]
    assert reference["resolution_status"] == "resolved"


def test_panos_group_relationships_preserve_unresolved_and_runtime_membership():
    source = """<config><shared><address>
      <entry name="SERVER"><ip-netmask>192.0.2.10/32</ip-netmask></entry>
      </address><address-group>
      <entry name="STATIC"><static><member>SERVER</member><member>MISSING</member></static></entry>
      <entry name="DYNAMIC"><dynamic><filter>'server'</filter></dynamic></entry>
      </address-group></shared></config>"""
    reporter = PaloAltoSourceReporter()
    preview = reporter.build_preview(reporter.analyze_source(source))
    groups = {row["name"]: row for row in preview["sections"]["address_groups"]}
    assert [item["resolution_status"] for item in groups["STATIC"]["relationship_members"]] == ["resolved", "unresolved"]
    assert groups["STATIC"]["resolved_member_count"] == 1
    assert groups["DYNAMIC"]["membership_completeness"] == "runtime_dependent"
    assert groups["DYNAMIC"]["relationship_members"] == []


def test_panos_address_inspector_projects_scope_resolved_policy_references():
    source = """<config><shared><address>
      <entry name="SERVER"><ip-netmask>192.0.2.10/32</ip-netmask></entry>
      </address><rulebase><security><rules><entry name="allow-server">
      <source><member>SERVER</member></source><destination><member>any</member></destination>
      <action>allow</action></entry></rules></security></rulebase></shared></config>"""
    preview = PaloAltoSourceReporter().build_preview(PaloAltoSourceReporter().analyze_source(source))
    address = preview["sections"]["addresses"][0]
    reference = address["incoming_references"][0]
    policy = preview["sections"]["policies"][0]
    assert reference["reference_type"] == "policy_source"
    assert reference["source_object_id"] == policy["object_id"]
    assert reference["resolution_status"] == "resolved"
