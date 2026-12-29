from __future__ import annotations

from copy import deepcopy

import io
from types import SimpleNamespace

from openpyxl import load_workbook

import pytest

from fwmigrate.vendors.fortigate.export.excel import _write_source_inventory_sheet
from fwmigrate.source_reporting.excel_lifecycle import new_report_workbook, report_workbook, save_report_workbook

from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
from fwmigrate.source_reporting import ExcelExportProfile

def test_source_inventory_repeated_text_keeps_cell_safety_and_overflow_coordinates():
    output = io.BytesIO()
    long_value = "a" * 32768
    rows = [(" =1+1", "\x01", long_value)] * 2
    with report_workbook(new_report_workbook()) as workbook:
        _write_source_inventory_sheet(workbook, SimpleNamespace(profile=ExcelExportProfile.FULL), rows=rows)
        save_report_workbook(workbook, output)
    output.seek(0)

    restored = load_workbook(output)
    inventory = restored["Source Inventory"]
    overflow = restored["Text Overflow"]
    for row in (4, 5):
        assert inventory[f"A{row}"].value == "' =1+1"
        assert inventory[f"A{row}"].data_type == "s"
        assert inventory[f"B{row}"].value == r"\u0001"
        assert f"!C{row}" in inventory[f"C{row}"].value
        parts = [values[4] for values in overflow.iter_rows(min_row=4, values_only=True)
                 if values[1] == f"C{row}"]
        assert "".join(parts) == long_value
    restored.close()

def test_multiple_nat_modes_keep_preview_and_excel_details():
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source('''config firewall policy
edit 1
set nat enable
set nat64 enable
next
end
''')
    before = deepcopy(analysis.extracted.config)
    preview = reporter.build_preview(analysis)['sections']
    assert len(preview['nat']) == 2
    assert 'Multiple NAT modes' in preview['policies'][0]['review']
    assert all(entry.translation_type in preview['policies'][0]['review'] for entry in analysis.derived.nat)
    for profile in (ExcelExportProfile.FULL, ExcelExportProfile.FAST):
        output = io.BytesIO()
        reporter.export_excel(analysis, output, profile=profile)
        workbook = load_workbook(output)
        sheet = workbook['Policies']
        headers = [cell.value for cell in sheet[3]]
        row = dict(zip(headers, next(sheet.iter_rows(min_row=4, values_only=True))))
        assert 'Interface Address' in row['SNAT Type']
        assert 'NAT64 IP Pool' in row['SNAT Type']
        assert 'Multiple NAT modes' in row['Review Reasons']
        assert workbook['Source NAT'].max_row == 5
    assert analysis.extracted.config == before


def test_address_values_match_preview_and_excel_without_mutation():
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source('''config firewall address
edit subnet
set subnet 192.0.2.0 255.255.255.0
next
edit range
set type iprange
set subnet 192.0.2.0 255.255.255.0
set start-ip 198.51.100.1
set end-ip 198.51.100.2
next
edit dns
set type fqdn
set fqdn example.com
next
edit wildcard
set type wildcard
set wildcard 192.0.2.0 0.0.0.255
next
edit wildcard-dns
set wildcard-fqdn *.example.com
next
edit ambiguous
set subnet 192.0.2.0 255.255.255.0
set fqdn example.com
next
end
config firewall address6
edit v6
set ip6 2001:db8::/64
next
end
''')
    before = deepcopy(analysis.extracted.config)
    projected = {item['name']: item for item in reporter.build_preview(analysis)['sections']['addresses']}
    preview = {name: item['value'] for name, item in projected.items()}
    assert preview['range'] == '198.51.100.1-198.51.100.2'
    assert preview['ambiguous'] == 'Ambiguous: subnet=192.0.2.0 255.255.255.0; fqdn=example.com'
    assert preview['v6'] == '2001:db8::/64'
    for profile in (ExcelExportProfile.FULL, ExcelExportProfile.FAST):
        output = io.BytesIO()
        reporter.export_excel(analysis, output, profile=profile)
        workbook = load_workbook(output)
        sheet = workbook['Addresses']
        headers = [cell.value for cell in sheet[3]]
        values = {row[headers.index('Name')]: row[headers.index('Value')]
                  for row in sheet.iter_rows(min_row=4, values_only=True)}
        assert values == preview
        for record in sheet.iter_rows(min_row=4, values_only=True):
            row = dict(zip(headers, record))
            expected = projected[row['Name']]
            assert row['Address Kind'] == expected['address_kind']
            assert row['Normalized Value'] == expected['normalized_value']
            assert row['Object ID'] == expected['object_id']
        workbook.close()
    assert analysis.extracted.config == before


def test_native_service_rows_are_separate_from_derived_expansions():
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source('''config firewall service category
edit custom-category
set comment category-comment
set future-category retained
next
end
config firewall service custom
edit mixed
set protocol TCP/UDP/SCTP
set tcp-portrange 80:1024-65535 443
set udp-portrange 53
set sctp-portrange 123
set category custom-category
set proxy disable
set fqdn example.com
set iprange 192.0.2.1-192.0.2.2
set application 123
set future-service retained
next
edit ping
set protocol ICMP
set icmptype 8
set icmpcode 0
next
end
config firewall service group
edit native-group
set member mixed ping
set proxy disable
next
end
''')
    before = deepcopy(analysis.extracted.config)
    shared = {}
    for profile in ExcelExportProfile:
        output = io.BytesIO()
        reporter.export_excel(analysis, output, profile=profile)
        workbook = load_workbook(output, data_only=True)
        for name in ('Services', 'Service Groups', 'Service Categories', 'Derived Service Expansions'):
            sheet = workbook[name]
            headers = [cell.value for cell in sheet[3]]
            rows = [dict(zip(headers, row)) for row in sheet.iter_rows(min_row=4, values_only=True)]
            if name in shared:
                assert rows == shared[name]
            shared[name] = rows
        services = {row['Name']: row for row in shared['Services']}
        assert set(services) == {'mixed', 'ping'}
        assert services['mixed']['TCP Port Range'] == '80:1024-65535 443'
        assert services['mixed']['UDP Port Range'] == '53'
        assert services['mixed']['SCTP Port Range'] == '123'
        assert services['mixed']['Category'] == 'custom-category'
        assert services['mixed']['Proxy'] == 'disable'
        assert 'tcp_portrange' in services['mixed']['Source Explicit Fields']
        for value in ('example.com', '192.0.2.1-192.0.2.2', '123', 'retained'):
            assert value in services['mixed']['Additional Settings']
        assert services['ping']['ICMP Type'] == 8
        assert services['ping']['ICMP Code'] == 0
        assert [row['Name'] for row in shared['Service Groups']] == ['native-group']
        assert 'mixed' in shared['Service Groups'][0]['Members']
        assert shared['Service Categories'][0]['Description'] == 'category-comment'
        assert 'retained' in shared['Service Categories'][0]['Additional Settings']
        derived = shared['Derived Service Expansions']
        assert all(row['Origin'] == 'Derived' for row in derived)
        assert any(row['Object Type'] == 'Service Group' and row['Generated'] == 'Yes' for row in derived)
        assert any(row['Source Service'] == 'mixed' and row['Generated'] == 'Yes' for row in derived)
        if profile == ExcelExportProfile.FULL:
            assert 'Native FortiGate source objects' in workbook['Services']['B2'].value
            assert 'Derived FortiGate service transformation output' in workbook['Derived Service Expansions']['B2'].value
    assert analysis.extracted.config == before


def test_explicit_address_selectors_match_preview_and_both_workbooks():
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

    reporter = FortiGateSourceReporter()
    selectors = {
        'geo': ('geography', 'set country MY', 'country=MY'),
        'dynamic': ('dynamic', 'set sub-type sdn\nset sdn connector\nset filter tag=web', 'sdn=connector'),
        'interface': ('interface-subnet', 'set interface port1', 'interface=port1'),
        'mac': ('mac', 'set macaddr 00:11:22:33:44:55', '00:11:22:33:44:55'),
        'tag': ('route-tag', 'set route-tag 0', 'route-tag=0'),
        'missing': ('geography', 'set subnet 192.0.2.0 255.255.255.0', 'Unknown:'),
        'future': ('future-type', 'set future-selector retained', 'Unsupported address type:'),
    }
    source = 'config firewall address\n' + ''.join(
        f'edit {name}\nset type {kind}\n{commands}\nnext\n'
        for name, (kind, commands, _) in selectors.items()
    ) + 'end\n'
    analysis = reporter.analyze_source(source)
    before = deepcopy(analysis.extracted.config)
    preview = {item['name']: item['value'] for item in reporter.build_preview(analysis)['sections']['addresses']}
    for name, (_, _, expected) in selectors.items():
        assert expected in preview[name]
    for profile in ExcelExportProfile:
        output = io.BytesIO()
        reporter.export_excel(analysis, output, profile=profile)
        sheet = load_workbook(output, data_only=True)['Addresses']
        headers = [cell.value for cell in sheet[3]]
        rows = {row[0]: dict(zip(headers, row)) for row in sheet.iter_rows(min_row=4, values_only=True)}
        assert {name: row['Value'] for name, row in rows.items()} == preview
        assert all('type' in row['Source Explicit Fields'] for row in rows.values())
        assert 'retained' in rows['future']['Additional Settings']
        assert rows['missing']['Analysis Status'] == 'REVIEW_REQUIRED'
        assert rows['future']['Analysis Status'] == 'REVIEW_REQUIRED'
    assert analysis.extracted.config == before


def test_duplicate_policy_identity_does_not_guess_nat_associations():
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source('''config firewall policy
edit 0
set name ordinary
set nat enable
next
edit 0
set name translated
set nat64 enable
next
end
''')
    preview = reporter.build_preview(analysis)['sections']
    assert len(preview['nat']) == 2
    assert all('Ambiguous policy identity' in row['review'] for row in preview['policies'])
    for profile in (ExcelExportProfile.FULL, ExcelExportProfile.FAST):
        output = io.BytesIO()
        reporter.export_excel(analysis, output, profile=profile)
        workbook = load_workbook(output)
        sheet = workbook['Policies']
        headers = [cell.value for cell in sheet[3]]
        for values in sheet.iter_rows(min_row=4, values_only=True):
            row = dict(zip(headers, values))
            assert row.get('SNAT Type') is None
            assert 'Ambiguous policy identity' in row['Review Reasons']
        assert workbook['Source NAT'].max_row == 5


@pytest.mark.parametrize("profile", [ExcelExportProfile.FAST, ExcelExportProfile.FULL])
def test_empty_routing_containers_do_not_export_phantom_configuration_rows(profile):
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source("config router bgp\nend\nconfig router ospf\nend\n")
    output = io.BytesIO()
    reporter.export_excel(analysis, output, profile=profile)
    output.seek(0)
    workbook = load_workbook(output, read_only=True)
    try:
        for sheet_name in ("BGP", "OSPF"):
            assert sheet_name not in workbook.sheetnames
        assert not analysis.extracted.config.routing.bgp_settings
        assert not analysis.extracted.config.routing.ospf_settings
    finally:
        workbook.close()


def test_policy_projection_defaults_and_advanced_profiles_match_both_exports():
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source("""config firewall policy
edit 20
set name first
set action accept
set casb-profile casb
set icap-profile icap
set virtual-patch-profile patch
set inspection-mode proxy
set profile-type single
set session-ttl 0
next
edit 10
set name second
set status disable
next
end
""")
    preview = reporter.build_preview(analysis)["sections"]["policies"]
    assert [row["rule_order"] for row in preview] == [1, 2]
    assert [row["effective_status"] for row in preview] == ["enable", "disable"]
    assert preview[0]["status"] is None
    for field, value in (("casb_profile", "casb"), ("icap_profile", "icap"), ("virtual_patch_profile", "patch")):
        assert preview[0][field] == value
    for profile in (ExcelExportProfile.FAST, ExcelExportProfile.FULL):
        output = io.BytesIO()
        reporter.export_excel(analysis, output, profile=profile)
        output.seek(0)
        with_context = load_workbook(output, read_only=True)
        try:
            header, *records = with_context["Policies"].iter_rows(min_row=3, values_only=True)
            rows = [dict(zip(header, row)) for row in records]
            assert [row["Policy Order"] for row in rows] == [1, 2]
            assert [row["Action"] for row in rows] == [row["effective_action"] for row in preview]
            assert [row["Status"] for row in rows] == ["Yes", "No"]
            assert rows[0]["Status Origin"] == "FORTIOS_DEFAULT"
            assert rows[1]["Status Origin"] == "EXPLICIT"
            assert rows[0]["CASB Profile"] == "casb"
            assert rows[0]["ICAP Profile"] == "icap"
            assert rows[0]["Virtual Patch Profile"] == "patch"
            assert rows[0]["Inspection Mode"] == "proxy"
            assert rows[0]["Profile Type"] == "single"
            assert "Source Name" not in header
        finally:
            with_context.close()


def test_compact_policy_columns_are_identical_for_fast_and_full():
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source("""config firewall policy
edit 10
set name first
set action accept
next
edit 20
set name second
set status disable
set nat disable
set comments late-comment
set future-setting retained
next
end
""")
    tables = []
    for profile in (ExcelExportProfile.FAST, ExcelExportProfile.FULL):
        output = io.BytesIO()
        reporter.export_excel(analysis, output, profile=profile)
        book = load_workbook(io.BytesIO(output.getvalue()), read_only=True)
        try:
            assert "VPN Phase 2" not in book.sheetnames
            header, *records = book["Policies"].iter_rows(min_row=3, values_only=True)
            assert "Source IPv6 Addresses" not in header
            assert "CASB Profile" not in header
            assert "Comments" in header
            assert "Additional Settings" in header
            assert "Policy Order" in header
            second = dict(zip(header, records[1]))
            assert second["Status"] == "No"
            assert second["NAT Enabled"] == "No"
            assert second["Comments"] == "late-comment"
            assert "retained" in second["Additional Settings"]
            tables.append((header, records))
        finally:
            book.close()
    assert tables[0] == tables[1]


def test_documented_nat_defaults_match_preview_and_excel():
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source("""#config-version=FGT60F-7.4.6-FW-build2726:opmode=0:vdom=0
config system settings
    set inspection-mode flow
end
config firewall policy
    edit 1
        set name "source-nat"
        set action accept
        set nat enable
        set dstintf "wan"
    next
end
""")
    before = deepcopy(analysis.extracted.config)
    preview = reporter.build_preview(analysis)['sections']
    assert preview['policies'][0]['nat_mode'] == 'Policy NAT'
    assert preview['nat'][0]['nat_applicability'] == 'Applicable'
    for profile in (ExcelExportProfile.FULL, ExcelExportProfile.FAST):
        output = io.BytesIO()
        reporter.export_excel(analysis, output, profile=profile)
        workbook = load_workbook(output)
        sheet = workbook['Policies']
        headers = [cell.value for cell in sheet[3]]
        row = dict(zip(headers, next(sheet.iter_rows(min_row=4, values_only=True))))
        assert row['NAT Applicability'] == 'Applicable'
        workbook.close()
    assert analysis.extracted.config == before


@pytest.mark.parametrize("profile", [ExcelExportProfile.FAST, ExcelExportProfile.FULL])
def test_interface_excel_retains_frontend_hierarchy(profile):
    source = """config system interface
    edit "port1"
        set vdom "root"
        set type physical
    next
    edit "bond1"
        set vdom "root"
        set type aggregate
        set member "port1"
    next
    edit "vlan10"
        set vdom "root"
        set interface "bond1"
        set vlanid 10
        set type vlan
    next
end
"""
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source(source)
    topology = {row["name"]: row for row in reporter.build_preview(analysis)["sections"]["interface_topology"]}
    output = io.BytesIO()
    reporter.export_excel(analysis, output, profile=profile)
    output.seek(0)
    workbook = load_workbook(output)
    sheet = workbook["Interfaces"]
    names = {row[0].value: row[0] for row in sheet.iter_rows(min_row=4)}
    for name in ("bond1", "port1", "vlan10"):
        cell = names[name]
        assert cell.alignment.indent == topology[name]["topology_depth"]
        assert sheet.row_dimensions[cell.row].outlineLevel == topology[name]["topology_depth"]
    assert names["bond1"].row < names["port1"].row
    assert names["bond1"].row < names["vlan10"].row
    assert sheet.sheet_properties.outlinePr.summaryBelow is False
    workbook.close()
