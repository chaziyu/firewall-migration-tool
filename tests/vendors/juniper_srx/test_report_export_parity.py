from io import BytesIO
import json
from pathlib import Path

from openpyxl import load_workbook

from fwmigrate.vendors.juniper_srx.source_report import JuniperSRXSourceReporter


FIXTURE = Path("tests/fixtures/juniper_srx/coverage_smoke.set")


def _workbook_values(workbook):
    return "\n".join(str(cell) for sheet in workbook.worksheets for row in sheet.values for cell in row)


def test_juniper_web_deferred_details_and_fast_full_excel_share_source_evidence():
    reporter = JuniperSRXSourceReporter()
    analysis = reporter.analyze_source(FIXTURE.read_text(encoding="utf-8"))
    preview = reporter.build_preview(analysis)
    deferred = reporter.build_preview(analysis, defer_details=True)
    address_details = reporter.build_preview(analysis, detail_section="addresses")

    assert preview["sections"]["addresses"][0]["name"] == "web"
    assert deferred["deferred_sections"]["addresses"] == 1
    assert address_details["rows"][0]["prefix"] == "192.0.2.10/32"

    exported = {}
    for profile in ("fast", "full"):
        stream = BytesIO()
        reporter.export_excel(analysis, stream, profile=profile)
        workbook = load_workbook(BytesIO(stream.getvalue()), read_only=True, data_only=True)
        values = _workbook_values(workbook)
        assert "allow-web" in values
        assert "192.0.2.10/32" in values
        assert "web-app" in values
        assert "Extraction Coverage" in workbook.sheetnames if profile == "full" else "Extraction Coverage" not in workbook.sheetnames
        exported[profile] = workbook

    for sheet_name in ("Addresses", "Security Policies", "Application Settings"):
        assert sheet_name in exported["fast"].sheetnames
        assert sheet_name in exported["full"].sheetnames
        assert list(exported["fast"][sheet_name].values)[2:] == list(exported["full"][sheet_name].values)[2:]

    for workbook in exported.values():
        assert "Policy Details" not in workbook.sheetnames
        header, *records = list(workbook["Security Policies"].values)[2:]
        assert records[0][header.index("Order")] == preview["sections"]["policies"][0]["rule_order"]
        assert "Value" in list(workbook["Addresses"].values)[2]
        workbook.close()


def test_vpn_and_administration_secrets_stay_redacted_in_web_and_full_excel():
    reporter = JuniperSRXSourceReporter()
    source = FIXTURE.read_text(encoding="utf-8") + "\n".join((
        'set security ike policy ike1 pre-shared-key ascii-text "JUNIPER_TEST_PSK"',
        'set system login user admin authentication encrypted-password "$9$JUNIPER_TEST_PASSWORD"',
        'set system radius-server 192.0.2.200 secret "JUNIPER_TEST_RADIUS_SECRET"',
    )) + "\n"
    analysis = reporter.analyze_source(source)
    preview = reporter.build_preview(analysis)
    stream = BytesIO()
    reporter.export_excel(analysis, stream, profile="full")
    workbook = load_workbook(BytesIO(stream.getvalue()), read_only=True, data_only=True)
    output = json.dumps(preview) + "\n" + _workbook_values(workbook)

    for secret in ("JUNIPER_TEST_PSK", "JUNIPER_TEST_PASSWORD", "JUNIPER_TEST_RADIUS_SECRET"):
        assert secret not in output


def test_juniper_engineer_preview_keeps_native_scope_and_deferred_policy_parity():
    reporter = JuniperSRXSourceReporter()
    analysis = reporter.analyze_source(FIXTURE.read_text(encoding="utf-8"))
    sections = reporter.build_preview(analysis)["sections"]
    assert sections["policies"][0]["rule_order"] == 1
    assert reporter.build_preview(analysis, detail_section="policies")["rows"] == sections["policies"]
    assert "address_book" in sections["addresses"][0]
    assert "associated_interface" not in sections["addresses"][0]
    assert "applications" in sections["policies"][0]
    assert "log_session_close" in sections["policies"][0]


def test_juniper_topology_and_inheritance_preview_contract():
    reporter = JuniperSRXSourceReporter()
    source = """set interfaces ge-0/0/1 unit 0 family inet address 192.0.2.1/24
set security zones security-zone trust interfaces ge-0/0/1.0
set security zones security-zone trust host-inbound-traffic system-services ssh
set security zones security-zone trust interfaces ge-0/0/1.0 host-inbound-traffic system-services ping
"""
    analysis = reporter.analyze_source(source)
    preview = reporter.build_preview(analysis, defer_details=True)
    topology = preview["sections"]["interface_topology"]
    parent = next(row for row in topology if row["name"] == "ge-0/0/1")
    child = next(row for row in topology if row["name"] == "ge-0/0/1.0")
    assert child["scope"] == parent["scope"] == "root"
    assert child["topology_parent_id"] == parent["topology_id"]
    assert parent["topology_child_count"] == 1
    interface = next(row for row in preview["sections"]["interfaces"] if row["name"] == child["name"])
    assert interface["management_access"] == ["ping"]
    for section in ("group_inheritance", "inheritance", "effective_objects"):
        rows = reporter.build_preview(analysis, detail_section=section)["rows"]
        assert isinstance(rows, list)
        assert len(rows) == preview["deferred_sections"][section]


def test_host_inbound_symbolic_exclusions_and_scope():
    from fwmigrate.vendors.juniper_srx.transform.host_inbound import HostInboundIndex

    objects = [
        {"context": "root", "object_type": "interface", "name": "ge-0/0/1",
         "attributes": {"units": {"0": {}}}},
        {"context": "root", "object_type": "security-zone", "name": "trust",
         "attributes": {"interfaces": ["ge-0/0/1.0"],
                        "host_inbound_system_services": ["all"],
                        "host_inbound_system_services_exclusions": ["ssh"]}},
    ]
    index = HostInboundIndex(objects, {})
    assert index.for_interface("root", "ge-0/0/1.0")["management_access"] == ["all except ssh"]
    assert index.for_interface("logical-system other", "ge-0/0/1.0")["management_access"] is None


def test_juniper_extended_deferred_sections_match_full_preview():
    reporter = JuniperSRXSourceReporter()
    analysis = reporter.analyze_source(FIXTURE.read_text(encoding="utf-8"))
    full = reporter.build_preview(analysis)
    deferred = reporter.build_preview(analysis, defer_details=True)
    for section in ("services", "service_groups", "idp_rules", "utm_profiles",
                    "juniper_firewall_filters", "juniper_nat_pools", "juniper_dhcp_pools"):
        rows = reporter.build_preview(analysis, detail_section=section)["rows"]
        assert rows == full["sections"].get(section, [])
        assert deferred["sections"][section] == []
        assert deferred["deferred_sections"][section] == len(rows)
    assert "inventory" not in deferred


def test_juniper_dependency_prefix_index_preserves_old_count_semantics():
    from types import SimpleNamespace
    from fwmigrate.vendors.juniper_srx.source_analysis import (
        _account_unresolved_dependencies, _dependency_belongs_to_section,
    )

    dependencies = [
        SimpleNamespace(result="UNRESOLVED", source_context=None, source_path="security policies"),
        SimpleNamespace(result="UNVERIFIED", source_context=None, source_path="security policies"),
        SimpleNamespace(result="AMBIGUOUS", source_context="logical-system a", source_path="security policies"),
        SimpleNamespace(result="RESOLVED", source_context=None, source_path="security policies"),
        SimpleNamespace(result="UNRESOLVED", source_context=None, source_path="security policies-extra"),
    ]
    sections = [
        SimpleNamespace(path="security", source_context=None),
        SimpleNamespace(path="security policies", source_context=None),
        SimpleNamespace(path="logical-systems a security policies", source_context="logical-system a"),
    ]
    expected = [sum(_dependency_belongs_to_section(dep, section) for dep in dependencies)
                for section in sections]
    _account_unresolved_dependencies(sections, dependencies)
    assert [section.unresolved_dependencies for section in sections] == expected


def test_juniper_policy_order_is_scoped_and_identical_in_excel():
    source = "\n".join([
        "set security policies from-zone trust to-zone untrust policy first match source-address any",
        "set security policies from-zone trust to-zone untrust policy first then permit",
        "set security policies from-zone trust to-zone untrust policy second match source-address any",
        "set security policies from-zone trust to-zone untrust policy second then deny",
        "set security policies from-zone dmz to-zone untrust policy third match source-address any",
        "set security policies from-zone dmz to-zone untrust policy third then permit",
        "set security policies global policy global-rule match source-address any",
        "set security policies global policy global-rule then deny",
    ]) + "\n"
    reporter = JuniperSRXSourceReporter()
    analysis = reporter.analyze_source(source)
    rows = reporter.build_preview(analysis, detail_section="policies")["rows"]
    expected = {row["name"]: row["rule_order"] for row in rows}
    assert expected == {"first": 1, "second": 2, "third": 1, "global-rule": 1}
    for profile in ("fast", "full"):
        output = BytesIO()
        reporter.export_excel(analysis, output, profile=profile)
        workbook = load_workbook(BytesIO(output.getvalue()), read_only=True)
        try:
            header, *records = workbook["Security Policies"].iter_rows(min_row=3, values_only=True)
            assert {row[header.index("Name")]: row[header.index("Order")] for row in records} == expected
        finally:
            workbook.close()


def test_juniper_excel_topology_keeps_logical_units_under_physical_interface():
    reporter = JuniperSRXSourceReporter()
    analysis = reporter.analyze_source("set interfaces ge-0/0/1 unit 0 family inet address 192.0.2.1/24\n")
    for profile in ("fast", "full"):
        output = BytesIO()
        reporter.export_excel(analysis, output, profile=profile)
        workbook = load_workbook(BytesIO(output.getvalue()))
        sheet = workbook["Interfaces"]
        name_col = next(cell.column for cell in sheet[3] if cell.value == "Name")
        names = {sheet.cell(row, name_col).value: sheet.cell(row, name_col) for row in range(4, sheet.max_row + 1)}
        assert names["ge-0/0/1"].row < names["ge-0/0/1.0"].row
        assert names["ge-0/0/1.0"].alignment.indent == 1
        assert sheet.row_dimensions[names["ge-0/0/1.0"].row].outlineLevel == 1
        workbook.close()
