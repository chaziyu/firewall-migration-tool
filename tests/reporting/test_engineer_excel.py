"""Engineer workbook regression coverage for both native exporters."""
from io import BytesIO

import pytest
from openpyxl import load_workbook

from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter

@pytest.mark.parametrize("profile", ["fast", "full"])
def test_central_snat_keeps_native_rule_order(profile):
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source("""config firewall central-snat-map
edit 20
set srcintf "port1"
set dstintf "port2"
set nat-ippool "pool"
next
edit 10
set srcintf "port2"
set dstintf "port1"
next
end
""")
    output = BytesIO()
    reporter.export_excel(analysis, output, profile=profile)
    workbook = load_workbook(output)
    sheet = workbook["Central SNAT"]
    rows = list(sheet.values)
    headers = rows[2]
    assert [row[headers.index("Rule #")] for row in rows[3:]] == [20, 10]
    assert [row[headers.index("Source Order")] for row in rows[3:]] == [1, 2]
    assert sheet.sheet_properties.tabColor is not None
    assert "Review Summary" in workbook.sheetnames

@pytest.mark.parametrize("profile", ["fast", "full"])
def test_pan_review_summary_and_nat_uncertainty(profile):
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source("""<config version="11.1.0"><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1"><rulebase><nat><rules><entry name="nat1"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source><destination><member>any</member></destination><service>any</service><source-translation><dynamic-ip-and-port><interface-address><interface>ethernet1/1</interface><ip>192.0.2.1</ip></interface-address></dynamic-ip-and-port></source-translation></entry></rules></nat></rulebase></entry></vsys></entry></devices></config>""")
    output = BytesIO()
    reporter.export_excel(analysis, output, profile=profile)
    workbook = load_workbook(output)
    rows = list(workbook["NAT Rules"].values)
    headers = rows[2]
    assert rows[3][headers.index("Effective Order")].startswith("Not determined")
    assert rows[3][headers.index("Source Interface Address")] == "192.0.2.1"
    assert "Source IP" not in headers
    assert "Review Summary" in workbook.sheetnames

def test_address_analysis_reports_scoped_duplicates_without_global_overlap_pairs():
    from fwmigrate.source_reporting.engineer_excel import address_analysis_rows

    native = [
        {"Object ID": "one", "Name": "a", "VDOM": "root", "Address Kind": "ip_subnet", "Normalized Value": "192.0.2.0/24"},
        {"Object ID": "two", "Name": "b", "VDOM": "root", "Address Kind": "ip_host", "Normalized Value": "192.0.2.10/32"},
        {"Object ID": "three", "Name": "c", "VDOM": "other", "Address Kind": "ip_host", "Normalized Value": "192.0.2.10/32"},
        {"Object ID": "four", "Name": "d", "VDOM": "root", "Address Kind": "ip_host", "Normalized Value": "192.0.2.10/32"},
    ]
    results = list(address_analysis_rows(native))
    assert len(results) == 2
    group, coverage = results
    assert group["Finding"] == "same_static_definition"
    assert group["Scope"] == "root" and group["Count"] == 2
    assert coverage["Finding"] == "Coverage" and coverage["Count"] == 4


def test_validation_links_to_unique_scoped_row_or_sheet():
    from fwmigrate.source_reporting.engineer_excel import finish_source_links, remember_source_link
    from fwmigrate.source_reporting.fast_xlsx import FastStreamWorkbook

    workbook = FastStreamWorkbook()
    review = workbook.create_sheet("Config Findings")
    addresses = workbook.create_sheet("Addresses")
    headers = ("Object", "VDOM", "Source Sheet")
    remember_source_link(review, 4, headers, {"Object": "a", "VDOM": "root", "Source Sheet": "Addresses", "Area": "address"})
    remember_source_link(review, 5, headers, {"Object": "b", "VDOM": "root", "Source Sheet": "Addresses", "Area": "address"})
    for row_number, name, scope in ((4, "a", "other"), (5, "a", "root"), (6, "b", "root"), (7, "b", "root")):
        remember_source_link(addresses, row_number, ("Name", "VDOM"), {"Name": name, "VDOM": scope, "Address Family": "ipv4"})
    finish_source_links(workbook)
    assert ("C4", "#'Addresses'!A5") in review._hyperlinks
    assert ("C5", "#'Addresses'!A1") in review._hyperlinks
    workbook.close()


def test_pan_nat_order_is_separate_from_security_and_uses_panorama_hierarchy():
    from fwmigrate.vendors.palo_alto.model.nat.rule import PANNATRule
    from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
    from fwmigrate.vendors.palo_alto.relationships.ordering import build_nat_order
    from fwmigrate.vendors.palo_alto.relationships.scopes import build_scope_hierarchy
    from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope

    shared = PANSourceScope(kind="shared", name="shared")
    parent = PANSourceScope(kind="device-group", name="parent")
    child = PANSourceScope(kind="device-group", name="child", parent_device_group="parent")
    from fwmigrate.vendors.palo_alto.model.nat.config import PANNATConfig
    config = PANOSConfig(scopes=[shared, parent, child], nat=PANNATConfig(rules=[
        PANNATRule(name=name, scope=scope, source_path=f"nat/{name}", source_order=order, rulebase_position=position)
        for order, (name, scope, position) in enumerate([
            ("shared-pre", shared, "pre"), ("parent-pre", parent, "pre"),
            ("child-pre", child, "pre"), ("child-post", child, "post"),
            ("parent-post", parent, "post"), ("shared-post", shared, "post"),
        ], 1)
    ]))
    rows = [entry for entry in build_nat_order(config, build_scope_hierarchy(config.scopes))
            if entry.target_scope == "device-group:child"]
    assert [entry.rule_name for entry in rows] == ["shared-pre", "parent-pre", "child-pre",
                                                    "child-post", "parent-post", "shared-post"]
    assert all(entry.complete and entry.rule_kind == "nat" for entry in rows)
    assert [entry.effective_order for entry in rows] == list(range(1, 7))



@pytest.mark.parametrize("vendor,reporter_name", [
    ("fortigate", "FortiGateSourceReporter"),
    ("palo_alto", "PaloAltoSourceReporter"),
    ("juniper_srx", "JuniperSRXSourceReporter"),
    ("cisco_asa", "CiscoASASourceReporter"),
    ("cisco_ftd", "CiscoFTDSourceReporter"),
    ("checkpoint", "CheckPointSourceReporter"),
])
def test_cross_vendor_diagnostics_profile_and_source_parity(vendor, reporter_name, monkeypatch):
    from collections import Counter
    from importlib import import_module
    from scripts.benchmarks.reporting_parity import _sources
    from fwmigrate.source_reporting.cell_values import excel_safe_value

    monkeypatch.setenv("FWMIGRATE_DISABLE_ONLINE_CHECKS", "1")
    reporter = getattr(import_module(f"fwmigrate.vendors.{vendor}.source_report"), reporter_name)()
    source, name = _sources()[vendor]
    analysis = reporter.analyze_source(source)
    preview = reporter.build_preview(analysis)
    expected = Counter(tuple(excel_safe_value(row.get(key)) or None
                             for key in ("severity", "domain", "object_name", "message"))
                       for row in preview["sections"]["validation"])
    names = {}
    for profile in ("fast", "full"):
        stream = BytesIO()
        reporter.export_excel(analysis, stream, profile=profile, source_name=name)
        workbook = load_workbook(BytesIO(stream.getvalue()))
        try:
            names[profile] = set(workbook.sheetnames)
            assert workbook.sheetnames[0] == "Summary"
            assert {"Config Findings", "Review Summary"} <= names[profile]
            detail = workbook["Config Findings"]
            headers = [cell.value for cell in detail[3]]
            columns = [headers.index(key) for key in ("Severity", "Area", "Object", "Finding")]
            rows = list(detail.iter_rows(min_row=4, values_only=True))
            assert Counter(tuple(row[index] or None for index in columns) for row in rows) == expected
            summary = workbook["Review Summary"]
            summary_headers = [cell.value for cell in summary[3]]
            count_index = summary_headers.index("Occurrences")
            link_index = summary_headers.index("First Detail")
            groups = list(summary.iter_rows(min_row=4)) if rows else []
            assert sum(row[count_index].value for row in groups) == len(rows)
            for row in groups:
                target = row[link_index].hyperlink.target
                assert target.startswith("#'Config Findings'!A")
                assert 4 <= int(target.rsplit("A", 1)[1]) <= len(rows) + 3
            for sheet in (detail, summary):
                assert sheet.sheet_properties.tabColor is not None
                assert sheet.freeze_panes == "A4"
                for row in sheet.iter_rows():
                    for cell in row:
                        if cell.hyperlink and cell.hyperlink.target.startswith("#'"):
                            target = cell.hyperlink.target.split("'!", 1)[0][2:].replace("''", "'")
                            assert target in names[profile]
        finally:
            workbook.close()
    assert "Source Inventory" not in names["fast"]
    assert "Source Inventory" in names["full"]
    assert "Extraction Coverage" not in names["fast"]
    assert names["fast"] <= names["full"]


@pytest.mark.parametrize("profile", ["fast", "full"])
def test_system_summary_uses_native_junos_evidence_and_separates_fmc_version(profile, monkeypatch):
    from scripts.benchmarks.reporting_parity import _sources
    from fwmigrate.vendors.juniper_srx.source_report import JuniperSRXSourceReporter
    from fwmigrate.vendors.cisco_ftd.source_report import CiscoFTDSourceReporter

    monkeypatch.setenv("FWMIGRATE_DISABLE_ONLINE_CHECKS", "1")

    def summary(reporter, source):
        analysis = reporter.analyze_source(source)
        preview = reporter.build_preview(analysis)
        output = BytesIO()
        reporter.export_excel(analysis, output, profile=profile)
        book = load_workbook(BytesIO(output.getvalue()), read_only=True)
        try:
            values = {row[1]: row[2] for row in book["Summary"].iter_rows(values_only=True)
                      if len(row) >= 3 and row[0] == "Source Details"}
            return preview, values
        finally:
            book.close()

    preview, values = summary(JuniperSRXSourceReporter(),
                              "set system host-name SRX-SYNTHETIC\n"
                              "set system time-zone Asia/Kuala_Lumpur\n"
                              "set system name-server 192.0.2.53\n"
                              "set system name-server 192.0.2.54\n"
                              "set system ntp server 192.0.2.123\n")
    assert values["Hostname"] == preview["hostname"] == "SRX-SYNTHETIC"
    assert values["Timezone"] == preview["source"]["time_zone"] == "Asia/Kuala_Lumpur"
    assert values["DNS Servers"] == ", ".join(row["name"] for row in preview["sections"]["system_dns"])
    assert values["DNS Servers"] == "192.0.2.53, 192.0.2.54"
    assert values["NTP Servers"] == ", ".join(row["name"] for row in preview["sections"]["system_ntp"])
    assert values["NTP Servers"] == "192.0.2.123"

    preview, values = summary(CiscoFTDSourceReporter(), _sources()["cisco_ftd"][0])
    assert preview["source_plane"] == "fmc-rest-bundle"
    assert values["FMC Version"] == "7.6.0"
    assert values["FTD Version"] == "Not reported"
    assert values["Serial Number"] == "Not reported"


def test_report_sheet_groups_follow_frontend_sections():
    from fwmigrate.source_reporting.engineer_excel import sheet_group, order_engineer_sheets

    expected = {
        "Source NAT": "Policies & NAT", "ACL Rules": "Policies & NAT",
        "Access Control Rules": "Policies & NAT", "Static NAT Mappings": "Policies & NAT",
        "Static Routes - VR": "Interfaces & Network", "SD-WAN Members": "Interfaces & Network",
        "Addresses": "Objects", "DNS Filter Profiles": "Security Profiles",
        "VPN Overview": "VPN", "VPN Address Pools": "VPN",
        "Authentication Profiles": "Users & Auth", "Managed FortiSwitches": "WiFi & Switch",
        "HA Configuration": "System & Logs", "Unresolved References": "Diagnostics & Coverage",
    }
    assert {name: sheet_group(name)[0] for name in expected} == expected
    assert order_engineer_sheets(("Source Inventory", "Summary", "Addresses", "Source NAT")) == (
        "Summary", "Source NAT", "Addresses", "Source Inventory",
    )


@pytest.mark.parametrize("defer_details", [False, True])
def test_asa_source_sections_keep_object_keys_after_worksheet_rename(defer_details):
    from fwmigrate.vendors.cisco_asa.source_report import CiscoASASourceReporter
    from fwmigrate.vendors.cisco_asa.web_report.shared import build_source_sections

    analysis = CiscoASASourceReporter().analyze_source(
        "object network HOST_A\n host 192.0.2.1\n"
        "object-group network GROUP_A\n network-object object HOST_A\n"
        "object service SERVICE_A\n service tcp destination eq 443\n"
    )
    source = build_source_sections(analysis.config, defer_details)
    assert [row["name"] for row in source["addresses"]] == ([] if defer_details else ["HOST_A"])
    assert [row["name"] for row in source["address_groups"]] == ["GROUP_A"]
    assert [row["name"] for row in source["services"]] == ["SERVICE_A"]
    assert not {"addresses", "address_groups", "services"} & source["other_source"].keys()
