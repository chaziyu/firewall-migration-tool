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
    review = workbook.create_sheet("Review Required")
    addresses = workbook.create_sheet("Addresses")
    headers = ("Object", "VDOM", "Source Sheet")
    remember_source_link(review, 4, headers, {"Object": "a", "VDOM": "root", "Source Sheet": "Addresses", "Category": "address"})
    remember_source_link(review, 5, headers, {"Object": "b", "VDOM": "root", "Source Sheet": "Addresses", "Category": "address"})
    for row_number, name, scope in ((4, "a", "other"), (5, "a", "root"), (6, "b", "root"), (7, "b", "root")):
        remember_source_link(addresses, row_number, ("Name", "VDOM"), {"Name": name, "VDOM": scope, "Address Family": "ipv4"})
    finish_source_links(workbook)
    assert ("C4", "#'Addresses'!A5") in review._hyperlinks
    assert ("C5", "#'Addresses'!A1") in review._hyperlinks
    workbook.close()


def test_pan_nat_order_is_separate_from_security_and_uses_panorama_hierarchy():
    from fwmigrate.vendors.palo_alto.model.nat import PANNATRule
    from fwmigrate.vendors.palo_alto.model.source import PANOSConfig
    from fwmigrate.vendors.palo_alto.relationships.policy_order import build_nat_order
    from fwmigrate.vendors.palo_alto.relationships.scopes import build_scope_hierarchy
    from fwmigrate.vendors.palo_alto.source_model import PANScope

    shared = PANScope(kind="shared", name="shared")
    parent = PANScope(kind="device-group", name="parent")
    child = PANScope(kind="device-group", name="child", parent_device_group="parent")
    config = PANOSConfig(scopes=[shared, parent, child], nat_rules=[
        PANNATRule(name=name, scope=scope, source_path=f"nat/{name}", source_order=order, rulebase_position=position)
        for order, (name, scope, position) in enumerate([
            ("shared-pre", shared, "pre"), ("parent-pre", parent, "pre"),
            ("child-pre", child, "pre"), ("child-post", child, "post"),
            ("parent-post", parent, "post"), ("shared-post", shared, "post"),
        ], 1)
    ])
    rows = [entry for entry in build_nat_order(config, build_scope_hierarchy(config.scopes))
            if entry.target_scope == "device-group:child"]
    assert [entry.rule_name for entry in rows] == ["shared-pre", "parent-pre", "child-pre",
                                                    "child-post", "parent-post", "shared-post"]
    assert all(entry.complete and entry.rule_kind == "nat" for entry in rows)
    assert [entry.effective_order for entry in rows] == list(range(1, 7))

