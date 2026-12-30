import io

from openpyxl import load_workbook

from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter


from tests.support.analysis import read_fixture
from tests.support.workbooks import export_and_open_workbook, export_sheet_rows


def _sheet_rows(source, name):
    return export_sheet_rows("palo_alto", source, name)


def test_excel_report_contains_native_domain_sheets():
    source = read_fixture("example_palo_alto.xml")
    workbook = export_and_open_workbook("palo_alto", source)
    sheetnames = set(workbook.sheetnames)
    workbook.close()
    assert {"Summary", "Config Findings", "Interfaces", "Security Policies"}.issubset(sheetnames)
    assert "Validation" not in sheetnames


def test_tags_sheet_exports_rows():
    rows = _sheet_rows("<config><shared><tag><entry name='production'><color>red</color><comments>keep</comments></entry></tag></shared></config>", "Tags")
    assert rows[0]["Name"] == "production"
    assert rows[0]["Color"] == "red"
    assert rows[0]["Comments"] == "keep"


def test_dhcp_rows_are_exported():
    rows = _sheet_rows("<config><shared><network><dhcp><interface><entry name='ethernet1/1'><server><mode>enabled</mode></server></entry></interface></dhcp></network></shared></config>", "DHCP Servers")
    assert (rows[0]["Interface"], rows[0]["Mode"]) == ("ethernet1/1", "enabled")


def test_sdwan_rows_are_exported():
    rows = _sheet_rows("<config><shared><network><sdwan><rules><entry name='prefer-primary'><description>keep</description></entry></rules></sdwan></network></shared></config>", "SD-WAN Rules")
    assert rows[0]["Name"] == "prefer-primary"


def test_identity_rows_are_exported():
    rows = _sheet_rows("<config><shared><local-user><entry name='alice'><disabled>no</disabled></entry></local-user></shared></config>", "Local Users")
    assert rows[0]["Name"] == "alice"


def test_globalprotect_rows_are_exported():
    rows = _sheet_rows("<config><shared><network><global-protect><portal><entry name='portal-main'/></portal></global-protect></network></shared></config>", "GlobalProtect Portals")
    assert rows[0]["Name"] == "portal-main"


def test_security_policy_columns_are_exported():
    rows = _sheet_rows("""<config><shared><rulebase><security><rules><entry name='allow'>
      <source-hip><member>hip-a</member></source-hip><destination-hip><member>hip-b</member></destination-hip>
      <icmp-unreachable>yes</icmp-unreachable><group-tag>group-a</group-tag>
    </entry></rules></security></rulebase></shared></config>""", "Security Policies")
    row = rows[0]
    assert (row["Source HIP"], row["Destination HIP"], row["ICMP Unreachable"], row["Group Tag"]) == ("hip-a", "hip-b", "yes", "group-a")


def test_nat_translation_columns_are_exported():
    rows = _sheet_rows("""<config><shared><rulebase><nat><rules><entry name='dnat'>
      <destination-translation><translated-address>192.0.2.5</translated-address><translated-port>443</translated-port><dns-rewrite><direction>reverse</direction></dns-rewrite></destination-translation>
    </entry></rules></nat></rulebase></shared></config>""", "NAT Rules")
    row = rows[0]
    assert row["Destination Translated Address"] == "192.0.2.5"
    assert row["Destination Translated Port"] == "443"
    assert row["DNS Rewrite Direction"] == "reverse"


def test_zone_columns_are_exported():
    rows = _sheet_rows("""<config><shared><zone><entry name='inside'><network><zone-protection-profile>protect</zone-protection-profile>
      <enable-packet-buffer-protection>yes</enable-packet-buffer-protection><net-inspection>yes</net-inspection>
    </network><user-acl><include-list><member>u1</member></include-list></user-acl></entry></zone></shared></config>""", "Zones")
    row = rows[0]
    assert (row["Zone Protection Profile"], row["Packet Buffer Protection"], row["Network Inspection"], row["User ACL Include"]) == ("protect", "yes", "yes", "u1")


def test_vulnerability_columns_are_exported():
    rows = _sheet_rows("""<config><shared><profiles><vulnerability><entry name='vuln'><rules><entry name='threat'>
      <action><block-ip><track-by>source</track-by><duration>60</duration></block-ip></action>
    </entry></rules></entry></vulnerability></profiles></shared></config>""", "Vulnerability Rules")
    assert (rows[0]["Rule Name"], rows[0]["Block IP Track By"], rows[0]["Block IP Duration"]) == ("threat", "source", "60")


def test_route_path_monitor_rows_preserve_router_ownership():
    source = """<config><shared><network>
      <virtual-router><entry name='vr-main'><routing-table><ip><static-route><entry name='vr-route'><path-monitor><monitor-destinations><entry name='probe-vr'><destination>192.0.2.1</destination></entry></monitor-destinations></path-monitor></entry></static-route></ip></routing-table></entry></virtual-router>
      <logical-router><entry name='lr-main'><vrf><entry name='production'><routing-table><ip><static-route><entry name='lr-route'><path-monitor><monitor-destinations><entry name='probe-lr'><destination-fqdn>probe.example</destination-fqdn></entry></monitor-destinations></path-monitor></entry></static-route></ip></routing-table></entry></vrf></entry></logical-router>
    </network></shared></config>"""
    rows = _sheet_rows(source, "Route Path Monitors")
    assert {(row["Router Type"], row["Router"], row["VRF"], row["Route Name"], row["Monitor Name"]) for row in rows} == {
        ("virtual-router", "vr-main", None, "vr-route", "probe-vr"),
        ("logical-router", "lr-main", "production", "lr-route", "probe-lr"),
    }


def test_service_override_values_are_exported():
    rows = _sheet_rows("""<config><shared><service>
      <entry name='disabled'><protocol><tcp><port>443</port><override><no/></override></tcp></protocol></entry>
      <entry name='enabled'><protocol><tcp><port>443</port><override><yes/></override></tcp></protocol></entry>
    </service></shared></config>""", "Services")
    enabled = {row["Name"]: row["Override Enabled"] for row in rows}
    assert enabled == {"disabled": "no", "enabled": "yes"}


def test_sdwan_interface_settings_are_exported():
    source = """<config><shared><network><sdwan><interface-profile><entry name='wan-primary'/></interface-profile></sdwan></network></shared>
      <devices><entry name='fw'><network><interface><ethernet><entry name='ethernet1/1'><layer3><sdwan-link-settings>
        <enable>yes</enable><ipv6-enable>no</ipv6-enable><sdwan-interface-profile>wan-primary</sdwan-interface-profile><upstream-nat><enable>yes</enable></upstream-nat>
      </sdwan-link-settings></layer3></entry></ethernet></interface></network></entry></devices></config>"""
    rows = _sheet_rows(source, "Interfaces")
    row = next(item for item in rows if item["Name"] == "ethernet1/1")
    assert (row["SD-WAN Enabled"], row["IPv6 SD-WAN Enabled"], row["SD-WAN Interface Profile"], row["Upstream NAT"]) == ("yes", "no", "wan-primary", "yes")


def test_formula_like_source_text_is_exported_as_literal():
    source = "<config><shared><tag><entry name='formula'><comments>=1+1</comments></entry></tag></shared></config>"
    sheet = export_and_open_workbook("palo_alto", source, read_only=False, data_only=False)["Tags"]
    headers = {cell.value: cell.column for cell in sheet[3]}
    cell = sheet.cell(4, headers["Comments"])
    assert cell.value == "'=1+1"
    assert cell.data_type != "f"


def test_partial_extraction_status_and_source_appendix_evidence():
    source = """<config><shared><network><dhcp><interface><entry name='ethernet1/1'><mode>auto</mode><server><future-setting>retain-me</future-setting></server></entry></interface></dhcp>
      <service><entry name='web'><protocol><tcp><port>443</port><future-tcp-setting>retain-protocol-source</future-tcp-setting></tcp></protocol></entry></service>
      <sdwan><traffic-distribution-profile><entry name='malformed'><link><entry><weight><member>not-a-scalar</member></weight></entry></link></entry></traffic-distribution-profile></sdwan>
    </network></shared></config>"""
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source(source)
    output = io.BytesIO()
    reporter.export_excel(analysis, output)
    workbook = load_workbook(io.BytesIO(output.getvalue()), read_only=True, data_only=True)
    inventory = list(workbook["Source Inventory"].iter_rows(min_row=4, values_only=True))
    dhcp = next(row for row in inventory if row[7] == "ethernet1/1")
    inventory_headers = next(workbook["Source Inventory"].iter_rows(min_row=3, max_row=3, values_only=True))
    assert dhcp[inventory_headers.index("Extraction Status")] == "Partial"
    dhcp_sheet = workbook["DHCP Servers"]
    headers = next(dhcp_sheet.iter_rows(min_row=3, max_row=3, values_only=True))
    dhcp_rows = [dict(zip(headers, row)) for row in dhcp_sheet.iter_rows(min_row=4, values_only=True)]
    assert dhcp_rows[0]["Analysis Status"] == "NO_VALIDATION_ISSUES"
    coverage = list(workbook["Extraction Coverage"].iter_rows(min_row=4, values_only=True))
    assert next(row for row in coverage if row[0] == "dhcp_interface")[4] == "Partial"
    appendix = list(workbook["PAN-OS Source Appendix"].iter_rows(min_row=4, values_only=True))
    assert any(row[7].endswith("server/future-setting") and row[9] == "retain-me" for row in appendix)
    assert any(row[7].endswith("protocol/tcp/future-tcp-setting") and row[9] == "retain-protocol-source" for row in appendix)
    assert "Services" in workbook.sheetnames and list(workbook["Services"].iter_rows(min_row=4, values_only=True))
    validation = list(workbook["Config Findings"].iter_rows(min_row=4, values_only=True))
    assert any(row[0] == "warning" and row[1] == "extraction" and "ValidationError" in str(row) for row in validation)
    unsupported = list(workbook["Unsupported Source"].iter_rows(min_row=4, values_only=True))
    assert any("not-a-scalar" in str(row) for row in unsupported)


def test_interface_units_only_link_to_parents_in_the_same_scope():
    source = """<config><devices>
      <entry name='fw-a'><vsys><entry name='vsys1'><import><network><interface><member>ethernet1/1</member></interface></network></import></entry></vsys>
        <network><interface><ethernet><entry name='ethernet1/1'><layer3/></entry></ethernet></interface></network>
      </entry>
      <entry name='fw-b'><vsys><entry name='vsys1'><import><network><interface><member>ethernet1/1</member></interface></network></import></entry></vsys>
        <network><interface><ethernet><entry name='ethernet1/1'><layer3><units><entry name='ethernet1/1.10'><tag>10</tag><layer3/></entry></units></layer3></entry></ethernet></interface></network>
      </entry>
    </devices></config>"""
    rows = _sheet_rows(source, "Interfaces")
    assert len(rows) == 3
    unit = next(row for row in rows if row["Name"] == "ethernet1/1.10")
    assert unit["Parent Interface"] == "ethernet1/1"
    assert unit["Device"] == "fw-b"


def test_source_appendix_does_not_repeat_nested_entry_evidence():
    source = """<config><shared><profiles><vulnerability><entry name='parent'>
      <rules><entry name='child'><severity>high</severity></entry></rules>
    </entry></vulnerability></profiles></shared></config>"""
    rows = _sheet_rows(source, "PAN-OS Source Appendix")
    entry_name_values = [row["Evidence Value"] for row in rows if row["Evidence Path"].endswith("/@name")]
    assert entry_name_values.count("parent") == 1
    assert entry_name_values.count("child") == 1


def test_source_appendix_element_rows_match_legacy_xml_with_tail_and_carriage_return():
    from dataclasses import replace
    from fwmigrate.vendors.palo_alto.export.excel_rows import _PANExcelContext, _source_appendix_rows
    from fwmigrate.vendors.palo_alto.model.common.source_identity import PANSourceRecord

    source = """<config><shared><profiles><vulnerability>
      <entry name="same"><description>first&#13;second</description><empty/><rules><entry name="nested"><severity>high</severity></entry></rules></entry>
      <entry name="tail"><future>retained</future></entry>tail evidence
    </vulnerability></profiles><future-settings mode="kept"><flag/></future-settings>
      <network><sdwan><traffic-distribution-profile><entry name="malformed"><link><entry><weight><member>not-a-scalar</member></weight></entry></link></entry></traffic-distribution-profile></sdwan></network>
    </shared>
    <devices><entry name="fw"><vsys><entry name="vsys1"><address><entry name="same"><ip-netmask>192.0.2.1</ip-netmask></entry></address></entry></vsys></entry></devices></config>"""
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source(source)
    original = list(_source_appendix_rows(_PANExcelContext(analysis, None)))
    legacy_records = [PANSourceRecord(**record.model_dump()) for record in analysis.config.source_inventory]
    legacy_config = analysis.config.model_copy(update={"source_inventory": legacy_records})
    legacy = list(_source_appendix_rows(_PANExcelContext(replace(analysis, config=legacy_config), None)))

    direct_rows = [row for row in original if row["Object"] != "tail"]
    legacy_rows = [row for row in legacy if row["Object"] != "tail"]
    assert direct_rows == legacy_rows
    assert any(row["Object"] == "tail" for row in original)
    assert any(row["Evidence Value"] == "first\nsecond" for row in original)
    assert any(row["Evidence Value"] == "yes" and row["Evidence Path"].endswith("/empty") for row in original)
    assert any(row["Evidence Value"] == "tail" for row in original)
    assert not any(row["Evidence Value"] == "tail evidence" for row in original)
    names = [row["Evidence Value"] for row in original if row["Evidence Path"].endswith("/@name")]
    assert names.count("same") == 2
    assert names.count("nested") == 1


def test_full_export_does_not_parse_retained_record_xml(monkeypatch):
    from fwmigrate.vendors.palo_alto.export import excel_rows

    source = "<config><shared><address>" + "".join(
        f'<entry name="host-{index}"><ip-netmask>192.0.2.1</ip-netmask></entry>' for index in range(10)
    ) + "</address></shared></config>"
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source(source)

    def unexpected_parse(_xml):
        raise AssertionError("FULL export parsed a retained source record")

    monkeypatch.setattr(excel_rows.ET, "fromstring", unexpected_parse)
    reporter.export_excel(analysis, io.BytesIO(), profile="full")


def test_full_streaming_export_preserves_all_rows_layout_and_collection_evidence():
    from copy import deepcopy
    from openpyxl.utils import get_column_letter
    from fwmigrate.vendors.palo_alto.export.excel_rows import ROW_BUILDERS, _PANExcelContext
    from fwmigrate.vendors.palo_alto.export.excel_schema import SHEET_HEADERS, SHEET_ORDER, HIDDEN_COLUMNS_BY_DEFAULT
    from fwmigrate.source_reporting.excel_style import excel_safe_value, extraction_report_value

    source = "<config><shared><address>" + "".join(
        f'<entry name="host-{index}"><ip-netmask>192.0.2.1</ip-netmask><description>  =host-{index}</description></entry>'
        for index in range(96)) + "</address></shared></config>"
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source(source)
    before = deepcopy(analysis.config.model_dump(mode="python"))
    context = _PANExcelContext(analysis, None, collection_status="PARTIAL")
    output = io.BytesIO()
    reporter.export_excel(analysis, output, profile="full", collection_status="PARTIAL",
                          collection_parts=[{"name": "config", "status": "PARTIAL", "complete": False, "count": 96}],
                          collection_warnings=["Incomplete source"])
    workbook = load_workbook(output)
    assert workbook.sheetnames == [*[name for name in SHEET_ORDER if name in workbook.sheetnames], "Diagnostic Coverage", "Diagnostic Inventory", "Collection Evidence"]
    assert "NAT Rules" not in workbook.sheetnames
    summary_values = [cell.value for row in workbook["Summary"] for cell in row]
    assert "FULL" in summary_values and "FAST" not in summary_values
    assert "FULL includes Source Inventory, Extraction Coverage, and PAN-OS Source Appendix." in summary_values
    for name in SHEET_ORDER:
        if name == "Summary":
            continue
        records = list(ROW_BUILDERS[name](context))
        if name not in workbook.sheetnames:
            assert not records, name
            continue
        sheet = workbook[name]
        headers = tuple(cell.value for cell in sheet[3])
        assert headers == tuple(header for header in SHEET_HEADERS[name] if header in headers)
        expected = [tuple(None if (value := excel_safe_value(extraction_report_value(name, header, row.get(header)))) == "" else value for header in headers)
                    for row in records]
        assert list(sheet.iter_rows(min_row=4, max_col=len(headers), values_only=True)) == expected
        assert sheet["B2"].value.startswith("FULL report. Row counts are listed in Summary.")
        assert f"A1:{get_column_letter(len(headers))}1" in sheet.merged_cells
        assert sheet["A2"].hyperlink.target == "#'Summary'!A1"
        assert sheet.auto_filter.ref == (f"A3:{get_column_letter(len(headers))}{len(expected) + 3}" if expected else None)
        assert all(sheet.column_dimensions[get_column_letter(column)].hidden
                   for column, header in enumerate(headers, 1) if header in HIDDEN_COLUMNS_BY_DEFAULT.get(name, ()))
        assert all(cell.data_type != "f" for row in sheet for cell in row)
    assert workbook["PAN-OS Source Appendix"].max_row == 96 * 3 + 3
    assert workbook["Collection Evidence"]["A2"].value == "Back to Summary"
    assert workbook["Collection Evidence"]["C4"].value is False
    assert workbook["Collection Evidence"]["E5"].value == "Incomplete source"
    workbook.close()
    assert analysis.config.model_dump(mode="python") == before








def _workbook(source):
    return export_and_open_workbook("palo_alto", source)


def test_validation_issue_is_exported_to_review_required_sheet():
    workbook = _workbook("<config><shared><address><entry name='bad'><ip-netmask>999.999.999.999</ip-netmask></entry></address></shared></config>")
    rows = list(workbook["Config Findings"].iter_rows(min_row=4, values_only=True))
    assert any("malformed ip_netmask" in str(row) for row in rows)


def test_same_named_scoped_rows_keep_review_reasons_in_their_scope():
    source = """<config><devices><entry name='panorama'><device-group>
      <entry name='dg-a'><pre-rulebase><security><rules><entry name='Allow-Web'><from><member>any</member></from><to><member>any</member></to><source><member>missing-a</member></source><destination><member>any</member></destination><action>allow</action></entry></rules></security></pre-rulebase></entry>
      <entry name='dg-b'><pre-rulebase><security><rules><entry name='Allow-Web'><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source><destination><member>any</member></destination><action>allow</action></entry></rules></security></pre-rulebase></entry>
    </device-group></entry></devices></config>"""
    workbook = _workbook(source)
    sheet = workbook["Security Policies"]
    headers = next(sheet.iter_rows(min_row=3, max_row=3, values_only=True))
    rows = [row for values in sheet.iter_rows(min_row=4, values_only=True) if (row := dict(zip(headers, values)))["Name"] == "Allow-Web"]
    assert len(rows) == 2
    by_scope = {row["Scope Name"]: row["Review Reasons"] for row in rows}
    assert "missing-a" in by_scope["dg-a"]
    assert not by_scope["dg-b"]
