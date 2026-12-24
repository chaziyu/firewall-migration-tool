from io import BytesIO

from openpyxl import load_workbook

from fwmigrate.vendors.palo_alto.source_accounting import build_source_accounting
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter


def test_dns_categories_extract_and_report_with_scoped_accounting():
    source = """<config><devices><entry name="fw"><vsys>
      <entry name="vsys1"><profiles><spyware><entry name="profile"><botnet-domains>
        <dns-security-categories>
          <entry name="same"><action>sinkhole</action><log-level>high</log-level><packet-capture>single-packet</packet-capture></entry>
          <entry name="same"><action>allow</action><future-field>keep</future-field></entry>
        </dns-security-categories>
        <advanced-dns-security-categories><entry name="advanced"><action>block</action><log-level>medium</log-level></entry></advanced-dns-security-categories>
      </botnet-domains></entry></spyware></profiles></entry>
      <entry name="vsys2"><profiles><spyware><entry name="profile"><botnet-domains>
        <dns-security-categories><entry name="same"><action>block</action></entry></dns-security-categories>
      </botnet-domains></entry></spyware></profiles></entry>
    </vsys></entry></devices></config>"""
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source(source)
    first, second = analysis.config.anti_spyware_profiles
    assert first.botnet_domains and first.dns_security_categories[0].packet_capture == "single-packet"
    assert first.dns_security_categories[1].raw_extra["future-field"] == "keep"
    assert first.advanced_dns_security_categories[0].packet_capture is None
    assert second.dns_security_categories[0].action == "block"
    records = [r for r in analysis.config.source_inventory if r.source_path.endswith(("/dns-security-categories/entry", "/advanced-dns-security-categories/entry"))]
    assert [analysis.accounting.inventory_status(r) for r in records] == ["EXTRACTED", "PARTIAL", "EXTRACTED", "EXTRACTED"]
    preview = reporter.build_preview(analysis)
    profiles = preview["sections"]["anti_spyware_profiles"]
    assert profiles[0]["dns_security_categories"][0]["log_level"] == "high"
    assert profiles[0]["advanced_dns_security_categories"][0]["action"] == "block"
    coverage = {row["domain"]: row for row in preview["extraction_coverage"]}
    assert (coverage["dns_security_categories"]["source_records"], coverage["dns_security_categories"]["typed_objects"]) == (3, 3)
    assert coverage["advanced_dns_security_categories"]["status"] == "EXTRACTED"
    output = BytesIO()
    reporter.export_excel(analysis, output, profile="full")
    workbook = load_workbook(BytesIO(output.getvalue()), read_only=True, data_only=True)
    rows = list(workbook["Anti-Spyware Profiles"].values)
    headers = next(row for row in rows if "DNS Security Categories" in row)
    row = next(row for row in rows if "single-packet" in str(row))
    assert "sinkhole" in row[headers.index("DNS Security Categories")]
    assert "advanced" in row[headers.index("Advanced DNS Security Categories")]
    rows = list(workbook["Extraction Coverage"].values)
    headers = next(row for row in rows if "Source Domain" in row)
    row = next(row for row in rows if "dns_security_categories" in row)
    assert row[headers.index("Source Records")] == 3
    assert row[headers.index("Typed Objects")] == 3
    first.advanced_dns_security_categories.clear()
    accounting = build_source_accounting(analysis.config, analysis.derived)
    assert accounting.inventory_status(records[2]) == "SOURCE_ONLY"



def test_dns_lists_exceptions_and_sinkhole_are_scoped_and_reported():
    source = """<config><devices><entry name="fw"><vsys>
      <entry name="vsys1"><profiles><spyware><entry name="profile"><botnet-domains>
        <lists><entry name="list"><action><sinkhole/></action><packet-capture>single-packet</packet-capture></entry>
          <entry name="list"><action><future><setting>keep</setting></future></action></entry></lists>
        <whitelist><entry name="example.test"/><entry name="unknown.test"><future>keep</future></entry></whitelist>
        <threat-exception><entry name="123"/></threat-exception>
        <sinkhole><ipv4-address>192.0.2.1</ipv4-address><ipv6-address>2001:db8::1</ipv6-address><future>keep</future></sinkhole>
      </botnet-domains></entry></spyware></profiles></entry>
      <entry name="vsys2"><profiles><spyware><entry name="profile"><botnet-domains>
        <lists><entry name="list"><action><block/></action></entry></lists>
        <whitelist><entry name="example.test"/></whitelist>
        <sinkhole><ipv4-address>192.0.2.2</ipv4-address></sinkhole>
      </botnet-domains></entry></spyware></profiles></entry>
    </vsys></entry></devices></config>"""
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source(source)
    first, second = analysis.config.anti_spyware_profiles
    assert first.dns_signature_lists[0].action == "sinkhole"
    assert first.dns_signature_lists[1].action is None
    assert "action" in first.dns_signature_lists[1].raw_extra
    assert second.dns_signature_lists[0].action == "block"
    assert first.dns_allow_list[0].name == "example.test"
    assert first.dns_threat_exceptions[0].name == "123"
    assert first.dns_sinkhole.ipv6_address == "2001:db8::1"
    assert first.dns_sinkhole.raw_extra["future"] == "keep"
    records = [r for r in analysis.config.source_inventory if "/botnet-domains/" in r.source_path and r.source_path.endswith("/entry")]
    assert [analysis.accounting.inventory_status(r) for r in records] == ["EXTRACTED", "PARTIAL", "EXTRACTED", "PARTIAL", "EXTRACTED", "EXTRACTED", "EXTRACTED"]
    preview = reporter.build_preview(analysis)
    profile = preview["sections"]["anti_spyware_profiles"][0]
    assert profile["dns_signature_lists"][0]["packet_capture"] == "single-packet"
    assert profile["dns_allow_list"][0]["name"] == "example.test"
    assert profile["dns_threat_exceptions"][0]["name"] == "123"
    assert profile["dns_sinkhole"]["ipv4_address"] == "192.0.2.1"
    coverage = {row["domain"]: row for row in preview["extraction_coverage"]}
    assert coverage["dns_signature_lists"]["source_records"] == coverage["dns_signature_lists"]["typed_objects"] == 3
    output = BytesIO()
    reporter.export_excel(analysis, output, profile="full")
    wb = load_workbook(BytesIO(output.getvalue()), read_only=True, data_only=True)
    rows = list(wb["Anti-Spyware Profiles"].values)
    header = next(row for row in rows if "DNS Signature Lists" in row)
    row = next(row for row in rows if "single-packet" in str(row))
    for column, value in (("DNS Signature Lists", "sinkhole"), ("DNS Allow List", "example.test"),
                          ("DNS Threat Exceptions", "123"), ("DNS Sinkhole", "192.0.2.1")):
        assert value in row[header.index(column)]
    rows = list(wb["Extraction Coverage"].values)
    header = next(row for row in rows if "Source Domain" in row)
    row = next(row for row in rows if "dns_signature_lists" in row)
    assert row[header.index("Source Records")] == row[header.index("Typed Objects")] == 3
    first.dns_threat_exceptions.clear()
    assert build_source_accounting(analysis.config, analysis.derived).inventory_status(records[4]) == "SOURCE_ONLY"
