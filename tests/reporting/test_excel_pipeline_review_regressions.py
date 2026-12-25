"""Source-to-workbook regressions for the Palo Alto / FortiGate export review."""

from copy import deepcopy
from ast import literal_eval
from io import BytesIO
import json
from zipfile import ZipFile

from openpyxl import load_workbook
import pytest

from fwmigrate.collection.contracts import CollectedSource, CollectionPart, CollectionStatus
from fwmigrate.collection.snapshot import make_snapshot, parse_snapshot, sanitize_source


def test_cisco_ftd_snapshot_preserves_long_virtual_router_part_names():
    name = "device/" + "d" * 80 + "/virtual_router/" + "v" * 80 + "/ipv4_static_routes"
    source_text = json.dumps({"format": "cisco-fmc-rest-export-v1", "objects": {}, "devices": []})
    source = CollectedSource("cisco_ftd", source_text, "live-cisco-fmc.json", "https",
                             CollectionStatus.SUCCESS, {"domain": "lab"},
                             (CollectionPart(name, "SUCCESS", True, 0),))

    restored = parse_snapshot(json.dumps(make_snapshot(source)).encode())

    assert restored.parts[0].name == name
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter
from tests.support.analysis import analyze_source_cached
from tests.support.workbooks import export_and_open_workbook


PAN = PaloAltoSourceReporter()


def export(reporter, source, profile="full"):
    if reporter is PAN:
        analysis = analyze_source_cached("palo_alto", source)
        before = deepcopy(analysis.config.model_dump())
        workbook = export_and_open_workbook("palo_alto", source, profile=profile, read_only=False, data_only=False)
        assert analysis.config.model_dump() == before
        return analysis, workbook
    analysis = reporter.analyze_source(source)
    before = deepcopy(analysis.config.model_dump())
    stream = BytesIO()
    reporter.export_excel(analysis, stream, profile=profile)
    assert analysis.config.model_dump() == before
    return analysis, load_workbook(BytesIO(stream.getvalue()))


def rows(workbook, sheet, header=None):
    header = header or (3 if sheet in {"Security Policies", "NAT Rules", "Virtual Router Routes", "Interfaces",
                                      "PAN-OS Source Inventory", "Extraction Coverage"} else 1)
    values = list(workbook[sheet].values)
    return [dict(zip(values[header - 1], value)) for value in values[header:]]


@pytest.fixture(scope="module")
def client(public_client):
    return public_client


PAN_SNMP = '''<config><devices><entry name="fw"><deviceconfig><system><snmp-setting>
<access-setting><version><v3><users><entry name="monitor">
<authpwd>AUTH_SENTINEL</authpwd><privpwd>PRIV_SENTINEL</privpwd><view>ordinary-view</view>
</entry></users></v3></version></access-setting></snmp-setting></system></deviceconfig></entry></devices></config>'''


@pytest.mark.parametrize("profile", ["fast", "full"])
def test_pan_credential_aliases_are_redacted_in_direct_snapshot_and_http_exports(client, profile):
    safe = sanitize_source("palo_alto", PAN_SNMP)
    assert "SENTINEL" not in safe
    assert "ordinary-view" in safe and 'name="monitor"' in safe
    assert sanitize_source("palo_alto", safe) == safe
    snapshot = make_snapshot(CollectedSource("palo_alto", PAN_SNMP, "synthetic.xml", "test", CollectionStatus.SUCCESS))
    restored = parse_snapshot(json.dumps(snapshot).encode())
    assert "SENTINEL" not in restored.source_text
    analysis, workbook = export(PAN, PAN_SNMP, profile)
    assert "SENTINEL" not in json.dumps(analysis.config.model_dump(mode="json"))
    assert "SENTINEL" not in json.dumps(PAN.build_preview(analysis))
    for sheet in workbook:
        assert not any("SENTINEL" in str(cell.value) for row in sheet for cell in row)
    response = client.post("/api/extract/excel", data={"source_vendor": "palo_alto", "excel_profile": profile,
        "file": (BytesIO(PAN_SNMP.encode()), "synthetic.xml")})
    assert response.status_code == 200
    with ZipFile(BytesIO(response.data)) as archive:
        assert all(b"SENTINEL" not in archive.read(name) for name in archive.namelist() if name.endswith(".xml"))


@pytest.mark.parametrize("profile", ["fast", "full"])
def test_pan_feature_rows_retain_full_device_scope(profile):
    source = "<config><devices>" + "".join(
        f'<entry name="{device}" serial="{device}"><vsys><entry name="vsys1"><address>'
        '<entry name="X"><ip-netmask>192.0.2.1/32</ip-netmask></entry></address></entry></vsys></entry>'
        for device in ("A", "B")) + "</devices></config>"
    _, workbook = export(PAN, source, profile)
    data = rows(workbook, "Addresses", 3)
    assert {row["Device Serial"] for row in data} == {"A", "B"}
    assert len({row["Scope Identity"] for row in data}) == 2
    assert len({row["Source Record"] for row in data}) == 2


def test_pan_policy_reference_display_does_not_join_nat_rule_of_same_name():
    source = '''<config><shared><address><entry name="A"><ip-netmask>192.0.2.1</ip-netmask></entry>
<entry name="B"><ip-netmask>192.0.2.2</ip-netmask></entry></address><rulebase>
<security><rules><entry name="R"><source><member>A</member></source></entry></rules></security>
<nat><rules><entry name="R"><source><member>B</member></source><source-translation>
<static-ip><translated-address>192.0.2.3</translated-address></static-ip></source-translation></entry></rules></nat>
</rulebase></shared></config>'''
    _, workbook = export(PAN, source)
    references = rows(workbook, "Security Policies")[0]["Resolved Source References"]
    assert "A ->" in references
    assert "B ->" not in references


def test_pan_route_diagnostics_stay_with_nested_owner_in_preview_and_excel():
    source = '<config><devices><entry name="fw"><network><virtual-router>' + "".join(
        f'<entry name="{name}"><routing-table><ip><static-route><entry name="default"><destination>'
        f'{destination}</destination></entry></static-route></ip></routing-table></entry>'
        for name, destination in (("VR1", "0.0.0.0/0"), ("VR2", "BAD"))
    ) + '</virtual-router></network></entry></devices></config>'
    analysis, workbook = export(PAN, source)
    data = {row["Virtual Router"]: row for row in rows(workbook, "Virtual Router Routes")}
    assert data["VR1"]["Analysis Status"] == "NO_VALIDATION_ISSUES"
    assert data["VR2"]["Analysis Status"] == "REVIEW_REQUIRED"
    assert len([issue for issue in analysis.validation.issues if "BAD" in issue.message]) == 1
    preview = PAN.build_preview(analysis)
    route_rows = preview["sections"]["routes"]
    assert len([row for row in route_rows if row["review"]]) == 1


def test_pan_standalone_vsys_rules_have_explicit_source_only_order():
    source = '''<config><devices><entry name="fw"><vsys><entry name="vsys1"><rulebase><security><rules>
<entry name="first"/><entry name="second"/></rules></security></rulebase></entry></vsys></entry></devices></config>'''
    analysis, workbook = export(PAN, source)
    assert [row.rule_name for row in analysis.derived.policy_order] == ["first", "second"]
    assert all(not row.complete for row in analysis.derived.policy_order)
    assert all("source-only" in row["Effective Order"] for row in rows(workbook, "Security Policies"))


@pytest.mark.parametrize("profile", ["fast", "full"])
def test_feature_settings_include_application_top_level_terms_and_explicit_vlan(profile):
    source = '''<config><devices><entry name="fw"><network><interface><ethernet><entry name="ethernet1/1">
<layer3><units><entry name="ethernet1/1.100"><tag>200</tag><ip><entry name="192.0.2.1/24"/></ip></entry></units></layer3>
</entry></ethernet></interface></network></entry></devices></config>'''
    _, workbook = export(PAN, source, profile)
    unit = next(row for row in rows(workbook, "Interfaces") if row["Name"] == "ethernet1/1.100")
    assert (unit["Unit / Subinterface"], unit["VLAN Tag"]) == ("ethernet1/1.100", "200")


@pytest.mark.parametrize("distribution", ["round-robin", "source-ip-hash", "ip-modulo", "ip-hash", "least-sessions", "future-choice"])
def test_pan_scalar_nat_distribution_survives_with_accurate_coverage(distribution):
    source = f'''<config><shared><rulebase><nat><rules><entry name="N"><dynamic-destination-translation>
<translated-address><member>192.0.2.1</member></translated-address><distribution>{distribution}</distribution>
</dynamic-destination-translation></entry></rules></nat></rulebase></shared></config>'''
    analysis, workbook = export(PAN, source)
    assert analysis.config.nat_rules[0].dynamic_destination_translation.distribution == distribution
    assert rows(workbook, "NAT Rules")[0]["Dynamic Destination Distribution"] == distribution
    status = next(row["Extraction Status"] for row in rows(workbook, "PAN-OS Source Inventory") if row["Object"] == "N")
    assert status == ("PARTIAL" if distribution == "future-choice" else "EXTRACTED")


@pytest.mark.parametrize("reporter,header", [(PAN, 3)])
@pytest.mark.parametrize("profile", ["fast", "full"])
def test_upstream_overflow_fix_preserves_actual_vendor_workbook_values(reporter, header, profile):
    value = "x" * 32767 + "=1+1😀END"
    source = f'<config><shared><address><entry name="X"><description>{value}</description></entry></address></shared></config>'
    _, workbook = export(reporter, source, profile)
    assert "See Text Overflow:" in rows(workbook, "Addresses", header)[0]["Description"]
    overflow = [row for row in list(workbook["Text Overflow"].values)[1:] if row[0] == "Addresses"]
    assert "".join(row[4] for row in overflow) == value
    assert all(cell.data_type != "f" for row in workbook["Text Overflow"] for cell in row)


@pytest.mark.parametrize("profile", ["fast", "full"])
def test_pan_nested_settings_ipv6_flags_and_service_group_fields_survive_download(client, profile):
    source = '''<config><shared>
      <service><entry name="svc"><future-root>ROOT_SERVICE</future-root><protocol>
        <tcp><port>443</port><future-control>TCP_EXTRA</future-control>
          <override><yes><timeout>60</timeout><future-override>OVERRIDE_EXTRA</future-override>
            <api-key>SECRET_SENTINEL</api-key></yes></override></tcp>
        <udp><port>53</port><future-control>UDP_EXTRA</future-control></udp>
      </protocol></entry></service>
      <service-group><entry name="group"><members><member>svc</member></members>
        <description>=GROUP_DESCRIPTION</description><disable-override>yes</disable-override>
      </entry></service-group>
      <rulebase><nat><rules><entry name="nat"><future-root>ROOT_NAT</future-root>
        <source-translation><dynamic-ip><translated-address><member>192.0.2.1</member></translated-address>
          <future-source>SOURCE_EXTRA</future-source><fallback><interface-address>
            <interface>ethernet1/2</interface><api-key>SECRET_SENTINEL</api-key>
          </interface-address></fallback></dynamic-ip></source-translation>
        <destination-translation><translated-address>192.0.2.2</translated-address>
          <future-destination>DESTINATION_EXTRA</future-destination>
          <dns-rewrite><direction>reverse</direction><future-dns>DNS_EXTRA</future-dns></dns-rewrite>
        </destination-translation>
      </entry></rules></nat></rulebase>
    </shared><devices><entry name="fw"><network><interface>
      <ethernet><entry name="ethernet1/1"><layer3><ipv6><address>
        <entry name="2001:db8::1/64"><enable>yes</enable></entry>
        <entry name="2001:db8::2/64"><enable>no</enable></entry>
        <entry name="2001:db8::3/64"/>
      </address></ipv6><units><entry name="ethernet1/1.10"><tag>10</tag><ipv6><address>
        <entry name="2001:db8:10::1/64"><enable>no</enable></entry>
      </address></ipv6></entry></units></layer3></entry></ethernet>
      <tunnel><units><entry name="tunnel.1"><ipv6><address>
        <entry name="2001:db8:20::1/64"><enable>yes</enable></entry>
      </address></ipv6></entry></units></tunnel>
    </interface></network></entry></devices></config>'''
    _, direct = export(PAN, source, profile)
    response = client.post("/api/extract/excel", data={"source_vendor": "palo_alto", "excel_profile": profile,
        "file": (BytesIO(source.encode()), "nested.xml")})
    assert response.status_code == 200
    downloaded = load_workbook(BytesIO(response.data))
    for workbook in (direct, downloaded):
        nat = rows(workbook, "NAT Rules")[0]["Additional Settings"]
        for value in ("ROOT_NAT", "SOURCE_EXTRA", "fallback", "ethernet1/2", "DESTINATION_EXTRA", "DNS_EXTRA"):
            assert value in nat
        services = {row["Protocol"]: row for row in rows(workbook, "Services", 3)}
        assert all("ROOT_SERVICE" in row["Additional Settings"] for row in services.values())
        assert "TCP_EXTRA" in services["tcp"]["Additional Settings"]
        assert "OVERRIDE_EXTRA" in services["tcp"]["Additional Settings"]
        assert "UDP_EXTRA" not in services["tcp"]["Additional Settings"]
        assert "UDP_EXTRA" in services["udp"]["Additional Settings"]
        group = rows(workbook, "Service Groups", 3)[0]
        assert group["Description"] == "'=GROUP_DESCRIPTION"
        assert group["Disable Override"] == "yes"
        interfaces = {row["Name"]: row for row in rows(workbook, "Interfaces")}
        physical = interfaces["ethernet1/1"]["Additional Settings"]
        assert literal_eval(physical.split("ipv6_addresses: ", 1)[1]) == (
            {"address": "2001:db8::1/64", "enable": "yes"},
            {"address": "2001:db8::2/64", "enable": "no"},
            {"address": "2001:db8::3/64"},
        )
        assert "'enable': 'no'" in interfaces["ethernet1/1.10"]["Additional Settings"]
        assert "'enable': 'yes'" in interfaces["tunnel.1"]["Additional Settings"]
        assert "SECRET_SENTINEL" not in str([value for sheet in workbook for value in sheet.values])
        assert all(cell.data_type != "f" for sheet in workbook for row in sheet for cell in row)


@pytest.mark.parametrize("profile", ["fast", "full"])
@pytest.mark.parametrize("section,settings,expected", [
    ("router static6", "set dst 2001:db8:100::/64\nset gateway 2001:db8::1", "Yes"),
    ("firewall addrgrp6", 'set member "IPv6-object"', "Yes"),
    ("firewall ippool6", "set startip 2001:db8::10\nset endip 2001:db8::20", "Yes"),
    ("firewall vipgrp6", 'set member "IPv6-vip"', "Yes"),
    ("system interface", "config ipv6\nset ip6-address 2001:db8::1/64\nend", "Yes"),
    ("router static", "set dst 192.0.2.0 255.255.255.0", "No"),
])
def test_fortigate_excel_ipv6_presence_includes_source_sections(profile, section, settings, expected):
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source(f"config {section}\nedit 1\n{settings}\nnext\nend")
    before = deepcopy(analysis.extracted.config.model_dump())
    output = BytesIO()
    reporter.export_excel(analysis, output, profile=profile)
    workbook = load_workbook(output)
    summary = {
        row[1]: row[2]
        for row in workbook["Summary"].values
        if len(row) >= 3 and row[1]
    }
    assert summary["IPv6 Explicit Configuration Present"] == expected
    assert analysis.extracted.config.model_dump() == before


@pytest.mark.parametrize("members", ["<member>ethernet1/1</member>", ""])
def test_pan_non_entry_import_has_consistent_inventory_preview_and_coverage(members):
    source = f'''<config><devices><entry name="fw"><vsys><entry name="vsys1"><import><network>
<interface>{members}</interface></network></import></entry></vsys></entry></devices></config>'''
    analysis, workbook = export(PAN, source)
    coverage = next(row for row in rows(workbook, "Extraction Coverage") if row["Source Domain"] == "interface_import")
    assert (coverage["Found"], coverage["Source Records"], coverage["Typed Objects"], coverage["Status"]) == ("yes", 1, 1, "EXTRACTED")
    assert any(row["Kind"] == "interface" and row["Extraction Status"] == "EXTRACTED"
               for row in rows(workbook, "PAN-OS Source Inventory"))
    preview = next(row for row in PAN.build_preview(analysis)["extraction_coverage"] if row["domain"] == "interface_import")
    assert (preview["source_records"], preview["typed_objects"], preview["status"]) == (1, 1, "EXTRACTED")
    evidence = rows(workbook, "PAN-OS Source Appendix", 3)
    if members:
        assert sum(row["Evidence Value"] == "ethernet1/1" for row in evidence) == 1


def test_pan_failed_non_entry_extraction_retains_inventory_and_failure_status(monkeypatch):
    from fwmigrate.vendors.palo_alto import source_builder

    original = source_builder.extract_typed

    def extract(element, path, context, order):
        if path[-3:] == ("import", "network", "interface"):
            raise ValueError("synthetic typed extraction failure")
        return original(element, path, context, order)

    monkeypatch.setattr(source_builder, "extract_typed", extract)
    source = '<config><devices><entry name="fw"><vsys><entry name="vsys1"><import><network><interface><member>ethernet1/1</member></interface></network></import></entry></vsys></entry></devices></config>'
    analysis = PAN.analyze_source(source)
    coverage = next(row for row in analysis.accounting.coverage if row.domain == "interface_import")
    assert (coverage.source_records, coverage.typed_objects, coverage.status) == (1, 0, "UNSUPPORTED")
    record = next(row for row in analysis.config.source_inventory if row.source_path.endswith("import/network/interface"))
    assert "ethernet1/1" in record.raw_xml


def _summary_map(workbook) -> dict[object, object]:
    return {
        row[1]: row[2]
        for row in workbook["Summary"].values
        if len(row) >= 3 and row[1] is not None
    }


def test_all_vendors_excel_summary_records_serial_number():
    from fwmigrate.vendors.checkpoint.source_report import CheckPointSourceReporter
    from fwmigrate.vendors.cisco_asa.source_report import CiscoASASourceReporter
    from fwmigrate.vendors.cisco_ftd.source_report import CiscoFTDSourceReporter
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
    from fwmigrate.vendors.juniper_srx.source_report import JuniperSRXSourceReporter

    fg = FortiGateSourceReporter()
    for source, expected in (
        ("#config-version=FG100E-7.2.9-FW-build1688-240101:opmode=0:vdom=0:user=admin\n#serial_number=FG100E4Q17003638\nconfig system global\nset hostname fg-edge\nend\n", "FG100E4Q17003638"),
        ("config system global\nset hostname fg-nosn\nend\n", "Not reported"),
    ):
        analysis = fg.analyze_source(source)
        output = BytesIO()
        fg.export_excel(analysis, output, profile="fast")
        summary = _summary_map(load_workbook(BytesIO(output.getvalue())))
        assert summary["Serial Number"] == expected

    for source, expected in (
        ('<config><devices><entry name="fw" serial="007200001234"><deviceconfig><system><hostname>pa-edge</hostname></system></deviceconfig></entry></devices></config>', "007200001234"),
        ('<config><devices><entry name="fw"><deviceconfig><system><hostname>pa-nosn</hostname></system></deviceconfig></entry></devices></config>', "Not reported"),
    ):
        _, wb = export(PAN, source, profile="fast")
        assert _summary_map(wb)["Serial Number"] == expected

    vendor_cases = [
        (CiscoASASourceReporter(), "hostname asa-edge\n"),
        (CiscoFTDSourceReporter(), "hostname ftd-edge\n"),
        (CheckPointSourceReporter(), json.dumps({"api-version": "1.9", "objects": []})),
        (JuniperSRXSourceReporter(), "set system host-name srx-edge\n"),
    ]
    for reporter, source in vendor_cases:
        analysis = reporter.analyze_source(source)
        output = BytesIO()
        reporter.export_excel(analysis, output, profile="fast")
        summary = _summary_map(load_workbook(BytesIO(output.getvalue())))
        assert "Serial Number" in summary
        assert summary["Serial Number"] == "Not reported"


def test_remaining_vendors_fast_and_full_excel_exports_use_streaming_workbook(monkeypatch):
    import fwmigrate.source_reporting.excel_lifecycle as excel_lifecycle
    from fwmigrate.source_reporting.fast_xlsx import FastStreamWorkbook
    from fwmigrate.vendors.checkpoint.source_report import CheckPointSourceReporter
    from fwmigrate.vendors.cisco_asa.source_report import CiscoASASourceReporter
    from fwmigrate.vendors.cisco_ftd.source_report import CiscoFTDSourceReporter
    from fwmigrate.vendors.juniper_srx.source_report import JuniperSRXSourceReporter

    used_writers: list[tuple[str, str, bool, bool]] = []
    original_fast_writer = excel_lifecycle._ReportFastExcelWriter
    active_case = ["", ""]

    def spy_fast_writer(workbook, archive):
        used_writers.append((active_case[0], active_case[1], isinstance(workbook, FastStreamWorkbook), workbook.write_only))
        return original_fast_writer(workbook, archive)

    def forbid_non_streaming_writer(workbook, archive):
        raise AssertionError(f"Non-streaming _ReportExcelWriter used for {active_case}")

    monkeypatch.setattr(excel_lifecycle, "_ReportFastExcelWriter", spy_fast_writer)
    monkeypatch.setattr(excel_lifecycle, "_ReportExcelWriter", forbid_non_streaming_writer)

    cases = [
        (
            "checkpoint",
            CheckPointSourceReporter(),
            json.dumps({
                "api-version": "1.9",
                "objects": [
                    {"uid": "h1", "name": "web-1", "type": "host", "ipv4-address": "192.0.2.10"},
                ],
            }),
            "Hosts",
        ),
        (
            "cisco_asa",
            CiscoASASourceReporter(),
            "hostname asa-edge\nobject network web-1\n host 192.0.2.10\n",
            "Network Objects",
        ),
        (
            "cisco_ftd",
            CiscoFTDSourceReporter(),
            json.dumps({
                "format": "cisco-fmc-rest-export-v1",
                "source": "fmc-rest-api",
                "domain": {"id": "d1", "name": "Global"},
                "objects": {"hosts": [{"id": "h1", "name": "web-1", "value": "192.0.2.10"}]},
                "access_policies": [],
                "nat_policies": [],
            }),
            "Managed Objects",
        ),
        (
            "juniper_srx",
            JuniperSRXSourceReporter(),
            "set system host-name srx-edge\nset security address-book global address web-1 192.0.2.10/32\n",
            "Address Books",
        ),
    ]

    for vendor_name, reporter, source, detail_sheet in cases:
        analysis = reporter.analyze_source(source)
        for profile in ("fast", "full"):
            active_case[:] = [vendor_name, profile]
            output = BytesIO()
            reporter.export_excel(analysis, output, profile=profile)
            wb = load_workbook(BytesIO(output.getvalue()))
            assert wb.sheetnames[0] == "Summary"
            assert any(cell.hyperlink is not None for row in wb["Summary"] for cell in row)
            sheet = wb[detail_sheet]
            assert sheet["A2"].value == "Back to Summary"
            assert sheet["A2"].hyperlink.target == "#'Summary'!A1"
            assert sheet.freeze_panes == "A4"
            assert sheet.auto_filter.ref
            if vendor_name == "checkpoint":
                headers = [cell.value for cell in sheet[3]]
                if "Additional Settings" in headers:
                    hidden_col = headers.index("Additional Settings") + 1
                    from openpyxl.utils import get_column_letter
                    assert sheet.column_dimensions[get_column_letter(hidden_col)].hidden

    assert len(used_writers) == 8
    assert all(is_fast and is_write_only for _, _, is_fast, is_write_only in used_writers)
