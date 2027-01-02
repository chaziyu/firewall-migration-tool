from __future__ import annotations

import ast
from io import BytesIO
from pathlib import Path

import pytest
from openpyxl import Workbook
from openpyxl import load_workbook
from openpyxl.utils import get_column_letter
from fwmigrate.source_reporting.options import ExcelExportProfile

from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter, PaloAltoSourceResult
from fwmigrate.vendors.palo_alto.export.excel_schema import HIDDEN_COLUMNS_BY_DEFAULT, SHEET_HEADERS, SHEET_ORDER
from fwmigrate.vendors.palo_alto.export.excel import _write_table
from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from fwmigrate.vendors.palo_alto.model.objects.address import PANAddress
from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope
from fwmigrate.vendors.palo_alto.pipeline import build_derived_views
from fwmigrate.vendors.palo_alto.relationships import build_relationship_result
from fwmigrate.vendors.palo_alto.source_accounting import build_source_accounting
from fwmigrate.vendors.palo_alto.transform import build_transformation_result
from fwmigrate.vendors.palo_alto.validation.models import PANOSValidationIssue, PANOSValidationResult


from tests.support.analysis import read_fixture
from tests.support.workbooks import export_and_open_workbook

FIXTURES = Path(__file__).parents[3] / "fixtures" / "palo_alto"


def _analysis_for_config(config, validation):
    config.source_accounting = build_source_accounting(config)
    relationships = build_relationship_result(config)
    transformations = build_transformation_result(config)
    return PaloAltoSourceResult(
        config=config,
        relationships=relationships,
        transformations=transformations,
        validation=validation,
        derived=build_derived_views(
            config,
            relationships=relationships,
            transformations=transformations,
        ),
    )


@pytest.mark.parametrize("row_count", [0, 1, 2])
def test_fast_filter_only_covers_sheets_with_data(row_count):
    workbook = Workbook(write_only=True)
    rows = ({"Name": "object"} for _ in range(row_count))
    assert _write_table(workbook, "Config Findings", rows) == row_count
    output = BytesIO()
    workbook.save(output)
    sheet = load_workbook(BytesIO(output.getvalue()))["Config Findings"]
    last_column = get_column_letter(len(SHEET_HEADERS["Config Findings"]))
    assert sheet.auto_filter.ref == (f"A3:{last_column}{row_count + 3}" if row_count else None)
    assert sheet["A1"].value == "Config Findings"
    assert sheet.freeze_panes


def _workbook(name: str, profile=ExcelExportProfile.FULL):
    return export_and_open_workbook(
        "palo_alto",
        read_fixture(f"palo_alto/{name}"),
        profile=profile.value,
        source_name=name,
        read_only=False,
        data_only=True,
    )


@pytest.mark.parametrize("name", [
    "objects.xml", "services.xml", "schedules.xml", "policies.xml",
    "nat_pipeline_conformance.xml", "interfaces_extended.xml",
    "integrated_firewall.xml", "integrated_panorama.xml", "dynamic_routing.xml",
])
def test_supported_fixtures_export_real_workbooks(name):
    workbook = _workbook(name)
    assert workbook.sheetnames[0] == "Summary"
    assert "Config Findings" in workbook.sheetnames
    assert "Validation" not in workbook.sheetnames
    assert "Source Inventory" in workbook.sheetnames
    assert workbook.sheetnames == [name for name in SHEET_ORDER if name in workbook.sheetnames] + ["Diagnostic Coverage", "Diagnostic Inventory"]
    assert any(row[1].value == "Source File" and row[2].value == name
               for row in workbook["Summary"] if len(row) >= 3)


def test_optional_empty_sheets_are_omitted_without_removing_schema_definitions():
    workbook = _workbook("objects.xml")
    assert "DHCP Servers" in SHEET_HEADERS
    assert "DHCP Servers" not in workbook.sheetnames
    assert "Route Path Monitors" in SHEET_HEADERS
    assert "Route Path Monitors" not in workbook.sheetnames


def test_virtual_router_redistribution_profiles_are_exported_with_filters():
    source = """<config><devices><entry name='fw'><network><virtual-router>
      <entry name='with-profiles'><redist-profile><entry name='connected'><priority>2</priority><action>redist</action><filter><type>connect</type><interface><member>ethernet1/1</member></interface><destination><member>10.0.0.0/8</member></destination></filter></entry></redist-profile></entry>
      <entry name='without-profiles'/>
    </virtual-router></network></entry></devices></config>"""
    reporter = PaloAltoSourceReporter()
    output = BytesIO()
    reporter.export_excel(reporter.analyze_source(source), output)
    sheet = load_workbook(BytesIO(output.getvalue()), data_only=True)["Virtual Routers"]
    headers = {cell.value: cell.column for cell in sheet[3]}
    rows = {sheet.cell(row, headers["Name"]).value: row for row in range(4, sheet.max_row + 1)}
    profile_text = sheet.cell(rows["with-profiles"], headers["Redistribution Profiles"]).value
    assert all(value in profile_text for value in ("connected", "priority: 2", "action: redist", "connect", "ethernet1/1", "10.0.0.0/8"))
    assert sheet.cell(rows["without-profiles"], headers["Redistribution Profiles"]).value is None


def test_workbook_uses_fortigate_presentation_structure():
    workbook = _workbook("objects.xml")
    summary = workbook["Summary"]
    addresses = workbook["Addresses"]
    assert summary["A3"].value == "Category"
    assert summary.freeze_panes == "A4"
    assert summary["A1"].fill.fgColor.rgb[-6:] == "17324D"
    assert any(row[1].value == "Export Profile" and row[2].value == "FULL"
               for row in summary if len(row) >= 3)
    assert addresses["A1"].value == "Addresses"
    assert addresses["A3"].value == "Name"
    assert addresses.freeze_panes == "A4"
    assert addresses.auto_filter.ref


@pytest.mark.parametrize("profile", [ExcelExportProfile.FULL, ExcelExportProfile.FAST])
def test_summary_inventory_has_inline_links_to_exported_sheets(profile):
    workbook = _workbook("objects.xml", profile=profile)
    summary = workbook["Summary"]
    for sheet in workbook.worksheets[1:]:
        assert sheet["A2"].value == "Back to Summary"
        assert sheet["A2"].hyperlink.target == "#'Summary'!A1"
    links = [row for row in summary if len(row) >= 3 and row[2].hyperlink]
    assert links
    assert all(row[2].value == "Open" for row in links)
    assert all(row[2].hyperlink.target == f"#'{row[0].value}'!A1" for row in links)
    assert all(row[0].value in workbook.sheetnames for row in links)
    assert all(cell.value != "Workbook navigation" for row in summary for cell in row)
    assert any(row[1].value == "Export Profile" and row[2].value == profile.value.upper()
               for row in summary if len(row) >= 3)
    assert any(row[1].value == "Source File" and row[2].value == "objects.xml"
               for row in summary if len(row) >= 3)


def test_source_and_derived_policy_order_are_separate():
    sheet = _workbook("policies.xml")["Security Policies"]
    headers = {cell.value: cell.column for cell in sheet[3]}
    assert sheet.cell(4, headers["Source Order"]).value == 14
    assert sheet.cell(4, headers["Rulebase Position"]).value == "pre"
    assert "source-only" not in sheet.cell(4, headers["Effective Order"]).value


def test_interface_sheet_contains_topology_relationships():
    source = """<config><devices><entry name='fw'><network><interface>
      <ethernet><entry name='ethernet1/1'><layer3><aggregate-group>ae1</aggregate-group><units><entry name='ethernet1/1.10'/></units></layer3></entry></ethernet>
      <aggregate-ethernet><entry name='ae1'><layer3/></entry></aggregate-ethernet>
    </interface></network></entry></devices></config>"""
    reporter = PaloAltoSourceReporter()
    output = BytesIO()
    reporter.export_excel(reporter.analyze_source(source), output)
    sheet = load_workbook(BytesIO(output.getvalue()), data_only=True)["Interfaces"]
    headers = {cell.value: cell.column for cell in sheet[3]}
    rows = {
        sheet.cell(row, headers["Name"]).value: row
        for row in range(4, sheet.max_row + 1)
        if sheet.cell(row, headers["Name"]).value
    }
    assert sheet.cell(rows["ethernet1/1"], headers["Aggregate Interface"]).value == "ae1"
    assert sheet.cell(rows["ethernet1/1.10"], headers["Parent Interface"]).value == "ethernet1/1"
    assert sheet.cell(rows["ethernet1/1.10"], headers["Topology Path"]).value.endswith("ethernet1/1, ae1")
    assert sheet.cell(rows["ethernet1/1.10"], headers["Topology Parent ID"]).value
    assert sheet.cell(rows["ethernet1/1.10"], headers["Topology Depth"]).value == 2
    assert '"structural-parent"' in sheet.cell(rows["ethernet1/1.10"], headers["Topology Relationships"]).value
    relationships = load_workbook(BytesIO(output.getvalue()), data_only=True)["Topology Relationships"]
    relationship_headers = {cell.value: cell.column for cell in relationships[3]}
    assert any(relationships.cell(row, relationship_headers["Relationship Type"]).value == "structural-parent"
               and relationships.cell(row, relationship_headers["Status"]).value == "RESOLVED"
               and relationships.cell(row, relationship_headers["Target Name"]).value == "ethernet1/1"
               for row in range(4, relationships.max_row + 1))


def test_fast_and_full_excel_export_the_same_topology_edges():
    from fwmigrate.source_reporting.options import ExcelExportProfile

    source = """<config><devices><entry name='fw'><network><interface>
      <ethernet><entry name='ethernet1/1'><layer3><units><entry name='ethernet1/1.10'/></units></layer3></entry></ethernet>
    </interface></network></entry></devices></config>"""
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source(source)
    edges = []
    for profile in (ExcelExportProfile.FAST, ExcelExportProfile.FULL):
        output = BytesIO()
        reporter.export_excel(analysis, output, profile=profile)
        workbook = load_workbook(BytesIO(output.getvalue()), data_only=True)
        sheet = workbook["Topology Relationships"]
        headers = {cell.value: cell.column for cell in sheet[3]}
        edges.append([
            (sheet.cell(row, headers["Relationship Type"]).value, sheet.cell(row, headers["Status"]).value,
             sheet.cell(row, headers["Source Name"]).value, sheet.cell(row, headers["Target Name"]).value)
            for row in range(4, sheet.max_row + 1)
        ])
    assert edges[0] == edges[1]
    assert edges[0] == [("structural-parent", "RESOLVED", "ethernet1/1.10", "ethernet1/1")]


def test_nat_rows_join_derived_values_by_full_source_identity():
    sheet = _workbook("nat_pipeline_conformance.xml")["NAT Rules"]
    headers = {cell.value: cell.column for cell in sheet[3]}
    assert sheet.cell(4, headers["Derived Source Translation Mode"]).value == "dynamic-ip-and-port"
    assert sheet.cell(6, headers["Derived Source Translation Mode"]).value == "static-ip"
    assert sheet.cell(6, headers["Derived Destination Translation Mode"]).value == "destination-translation"


def test_row_builders_do_not_reimplement_relationships_or_transforms():
    root = Path(__file__).parents[4] / "src" / "fwmigrate" / "vendors" / "palo_alto" / "export" / "excel_rows"
    calls = {
        node.func.id
        for path in root.rglob("*.py")
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert calls.isdisjoint({"resolve_references", "build_policy_order", "build_scope_hierarchy", "transform_nat"})


@pytest.mark.parametrize(("scopes", "target"), [
    ((PANSourceScope(kind="vsys", name="vsys1", device_serial="A"), PANSourceScope(kind="vsys", name="vsys1", device_serial="B")), 1),
    ((PANSourceScope(kind="shared", name="shared"), PANSourceScope(kind="vsys", name="vsys1")), 0),
    ((PANSourceScope(kind="device-group", name="dg-a", device_group="dg-a"), PANSourceScope(kind="device-group", name="dg-b", device_group="dg-b")), 1),
    ((PANSourceScope(kind="template", name="base"), PANSourceScope(kind="template-stack", name="base", template_stack="base")), 0),
])
def test_validation_issues_stay_on_the_matching_native_scope(scopes, target):
    addresses = [PANAddress(name="duplicate", source_path=f"addresses/{index}", scope=scope) for index, scope in enumerate(scopes)]
    issue = PANOSValidationIssue("warning", "address", "scoped warning", source_name="duplicate",
                                 source_scope=scopes[target], scope_identity=f"{scopes[target].kind}:{scopes[target].name}", object_type="address")
    from fwmigrate.vendors.palo_alto.model.objects.config import PANObjectConfig
    analysis = _analysis_for_config(
        PANOSConfig(objects=PANObjectConfig(addresses=addresses)),
        PANOSValidationResult((issue,)),
    )
    output = BytesIO()
    PaloAltoSourceReporter().export_excel(analysis, output)
    sheet = load_workbook(BytesIO(output.getvalue()), data_only=True)["Addresses"]
    reason_col = next(cell.column for cell in sheet[3] if cell.value == "Review Reasons")
    assert [sheet.cell(row, reason_col).value == "scoped warning" for row in (4, 5)] == [target == 0, target == 1]


def test_plain_writer_preserves_values_and_layout_after_reload():
    workbook = Workbook()
    workbook.remove(workbook.active)
    rows = iter((
        {"Effective Order": "derived", "__review__": True},
        {"Effective Order": "derived", "__error__": True},
        {"Effective Order": "derived"},
        {"Effective Order": "derived"},
        {},
    ))
    assert _write_table(workbook, "Security Policies", rows, full=True) == 5
    output = BytesIO()
    workbook.save(output)
    sheet = load_workbook(BytesIO(output.getvalue()))["Security Policies"]
    headers = {cell.value: cell.column for cell in sheet[3]}
    derived = headers["Effective Order"]
    assert [sheet.cell(row, derived).value for row in range(4, 8)] == ["derived"] * 4
    assert sheet.sheet_view.showGridLines
    assert all(not cell.has_style for row in sheet.iter_rows(min_row=4) for cell in row)
    assert all(16 <= sheet.column_dimensions[get_column_letter(column)].width <= 44
               for column in range(1, len(SHEET_HEADERS["Security Policies"]) + 1))
    assert any(dimension.width == 44 for dimension in sheet.column_dimensions.values())
    assert sheet["A3"].font.sz == 10
    assert sheet["A3"].alignment.wrap_text
    assert sheet.row_dimensions[3].height == 30
    assert sheet["B2"].value.startswith("FULL report. Row counts are listed in Summary.")
    assert sheet.auto_filter.ref == f"A3:{get_column_letter(len(SHEET_HEADERS['Security Policies']))}8"
    assert sheet.freeze_panes == "D4"
    hidden = HIDDEN_COLUMNS_BY_DEFAULT.get("Security Policies", ())
    assert hidden
    assert all(sheet.column_dimensions[get_column_letter(column)].hidden
               for column, header in enumerate(SHEET_HEADERS["Security Policies"], 1) if header in hidden)


def test_full_export_safely_writes_repeated_short_and_overflow_text():
    long_description = "a" * 32768
    addresses = [
        PANAddress(name="=1+1", source_path=f"addresses/{i}", description=long_description)
        for i in range(2)
    ]
    from fwmigrate.vendors.palo_alto.model.objects.config import PANObjectConfig
    analysis = _analysis_for_config(
        PANOSConfig(objects=PANObjectConfig(addresses=addresses)),
        PANOSValidationResult(()),
    )
    output = BytesIO()
    PaloAltoSourceReporter().export_excel(analysis, output, profile=ExcelExportProfile.FULL)
    with output:
        output.seek(0)
        workbook = load_workbook(output)
        sheet = workbook["Addresses"]
        columns = {cell.value: cell.column for cell in sheet[3]}
        overflow = list(workbook["Text Overflow"].iter_rows(min_row=4, values_only=True))
        for row in (4, 5):
            name = sheet.cell(row, columns["Name"])
            assert (name.value, name.data_type) == ("'=1+1", "s")
            description = sheet.cell(row, columns["Description"])
            assert f"Addresses!{description.coordinate}" in description.value
            assert "".join(part[4] for part in overflow if part[:2] == ("Addresses", description.coordinate)) == long_description
        workbook.close()


def test_engineer_export_identity_management_and_policy_core_parity():
    source = """<config><mgt-config><users><entry name="admin"><phash>synthetic-secret</phash>
      <permissions><role-based><superuser>yes</superuser></role-based></permissions></entry></users></mgt-config>
      <shared><authentication-profile>
        <entry name="without-mfa"><method><local-database/></method><multi-factor-auth><mfa-enable>no</mfa-enable></multi-factor-auth></entry>
        <entry name="with-mfa"><method><local-database/></method><multi-factor-auth><mfa-enable>yes</mfa-enable></multi-factor-auth></entry>
        <entry name="unspecified"><method><local-database/></method></entry>
      </authentication-profile></shared>
      <devices><entry name="fw"><network>
        <profiles><interface-management-profile><entry name="mgmt"><https>yes</https><ping>yes</ping>
          <permitted-ip><entry name="192.0.2.0/24"/></permitted-ip></entry></interface-management-profile></profiles>
        <interface><ethernet><entry name="ethernet1/1"><layer3><interface-management-profile>mgmt</interface-management-profile>
          <units><entry name="ethernet1/1.10"><tag>10</tag></entry></units></layer3></entry>
          <entry name="ethernet1/2"><layer3><interface-management-profile>missing</interface-management-profile></layer3></entry>
        </ethernet></interface>
      </network></entry></devices></config>"""
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source(source)
    snapshots = []
    for profile in (ExcelExportProfile.FAST, ExcelExportProfile.FULL):
        output = BytesIO()
        reporter.export_excel(analysis, output, profile=profile)
        workbook = load_workbook(BytesIO(output.getvalue()), data_only=True)
        core = {}
        for name in ("Interfaces", "Administrators", "Authentication Profiles"):
            sheet = workbook[name]
            headers = [cell.value for cell in sheet[3]]
            core[name] = {row[headers.index("Name")]: dict(zip(headers, row))
                          for row in sheet.iter_rows(min_row=4, values_only=True)}
            assert sheet.freeze_panes and sheet.auto_filter.ref
        assert core["Interfaces"]["ethernet1/1"]["Management Access"] == "HTTPS, PING"
        assert core["Interfaces"]["ethernet1/1"]["Management Permitted IPs"] == "192.0.2.0/24"
        assert core["Interfaces"]["ethernet1/1.10"]["Management Access"] == "Not configured"
        assert core["Interfaces"]["ethernet1/2"]["Management Access"] == "Unknown"
        assert core["Authentication Profiles"]["without-mfa"]["MFA Configuration"] == "Disabled"
        assert core["Authentication Profiles"]["with-mfa"]["MFA Configuration"] == "Enabled"
        assert core["Authentication Profiles"]["unspecified"]["MFA Configuration"] == "Not configured"
        assert core["Administrators"]["admin"]["Authentication"] == "Local Password"
        assert core["Administrators"]["admin"]["MFA Configuration"] == "Unverified"
        assert not any("synthetic-secret" in str(cell.value) for sheet in workbook for row in sheet for cell in row)
        snapshots.append(core)
        workbook.close()
    assert snapshots[0] == snapshots[1]


def test_policy_origin_and_nat_summary_preserve_source_order():
    workbook = _workbook("nat_pipeline_conformance.xml", ExcelExportProfile.FAST)
    sheet = workbook["NAT Rules"]
    headers = [cell.value for cell in sheet[3]]
    rows = [dict(zip(headers, values)) for values in sheet.iter_rows(min_row=4, values_only=True)]
    assert rows[0]["Name"] == "dipp-pool-rule"
    assert rows[0]["Translation Summary"] == "Source"
    assert next(row for row in rows if row["Name"] == "static-twice-rule")["Translation Summary"] == "Source + destination"
    assert all("Unresolved References" in row for row in rows)
    workbook.close()
    workbook = _workbook("policies.xml", ExcelExportProfile.FAST)
    sheet = workbook["Security Policies"]
    headers = [cell.value for cell in sheet[3]]
    rows = [dict(zip(headers, values)) for values in sheet.iter_rows(min_row=4, values_only=True)]
    assert rows[0]["Name"] == "Pre-First"
    assert rows[0]["Rule Origin"] == "Configured"
    assert all(row["Rule Origin"] in {"Configured", "Default"} for row in rows)
    workbook.close()


def test_route_next_hop_and_certificate_reference_evidence():
    source = """<config><shared>
      <certificate><entry name="test-cert"><common-name>example.invalid</common-name>
        <not-valid-after>Jan 01 00:00:00 2030 GMT</not-valid-after></entry></certificate>
      <ssl-tls-service-profile><entry name="tls"><certificate>test-cert</certificate></entry></ssl-tls-service-profile>
      </shared><devices><entry name="fw"><network><virtual-router>
      <entry name="vr1"><routing-table><ip><static-route>
        <entry name="ip-route"><destination>192.0.2.0/24</destination><nexthop><ip-address>198.51.100.1</ip-address></nexthop></entry>
        <entry name="vr-route"><destination>203.0.113.0/24</destination><nexthop><next-vr>vr2</next-vr></nexthop></entry>
        <entry name="discard-route"><destination>10.0.0.0/8</destination><nexthop><discard/></nexthop></entry>
      </static-route></ip></routing-table></entry><entry name="vr2"/>
      </virtual-router></network></entry></devices></config>"""
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source(source)
    output = BytesIO()
    reporter.export_excel(analysis, output, profile=ExcelExportProfile.FAST)
    workbook = load_workbook(BytesIO(output.getvalue()), data_only=True)

    def records(sheet, name):
        headers = [cell.value for cell in workbook[sheet][3]]
        return {row[headers.index(name)]: dict(zip(headers, row))
                for row in workbook[sheet].iter_rows(min_row=4, values_only=True)}

    routes = records("Static Routes - VR", "Route Name")
    assert routes["ip-route"]["Next Hop Type"] == "ip-address"
    assert routes["ip-route"]["Next Hop"] == "198.51.100.1"
    assert routes["vr-route"]["Next Hop Type"] == "next-vr"
    assert routes["vr-route"]["Next Hop"] == "vr2"
    assert routes["discard-route"]["Next Hop Type"] == "discard"
    assert "tls" in records("Certificates", "Name")["test-cert"]["Referenced By"]
    assert "test-cert" in records("SSL-TLS Service Profiles", "Name")["tls"]["Reference Evidence"]
    workbook.close()
