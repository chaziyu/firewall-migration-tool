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
    assert rows[3][headers.index("Source Interface Address")] == rows[3][headers.index("Source IP")]
    assert "Review Summary" in workbook.sheetnames
