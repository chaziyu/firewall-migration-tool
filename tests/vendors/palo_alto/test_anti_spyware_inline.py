from io import BytesIO

from openpyxl import load_workbook

from fwmigrate.vendors.palo_alto.source_accounting import build_source_accounting
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter


def test_inline_cloud_and_signature_exceptions_report_and_account_by_scope():
    source = """<config><devices><entry name="fw"><vsys>
    <entry name="one"><profiles><spyware><entry name="p">
      <mica-engine-spyware-enabled><entry name="m"><inline-policy-action>reset-both</inline-policy-action><local-deep-learning>yes</local-deep-learning></entry>
        <entry name="m"><inline-policy-action>allow</inline-policy-action><future>keep</future></entry></mica-engine-spyware-enabled>
      <threat-exception><entry name="123"><action><block-ip><track-by>source</track-by><duration>60</duration></block-ip></action>
        <packet-capture>single-packet</packet-capture><exempt-ip><member>192.0.2.5</member><entry name="192.0.2.1"/><entry name="192.0.2.2"><future>keep</future></entry></exempt-ip></entry></threat-exception>
    </entry></spyware></profiles></entry>
    <entry name="two"><profiles><spyware><entry name="p">
      <mica-engine-spyware-enabled><entry name="m"><inline-policy-action>allow</inline-policy-action></entry></mica-engine-spyware-enabled>
      <threat-exception><entry name="123"><action><default/></action><exempt-ip><entry name="192.0.2.1"/></exempt-ip></entry></threat-exception>
    </entry></spyware></profiles></entry></vsys></entry></devices></config>"""
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source(source)
    first, second = analysis.config.anti_spyware_profiles
    assert first.inline_cloud_models[0].inline_policy_action == "reset-both"
    assert first.inline_cloud_models[0].local_deep_learning == "yes"
    assert first.inline_cloud_models[1].raw_extra["future"] == "keep"
    assert "mica-engine-spyware-enabled" not in first.raw_extra
    assert first.threat_exceptions
    exc = first.signature_exceptions[0]
    assert exc.action == "block-ip" and exc.action_settings["duration"] == "60"
    assert exc.packet_capture == "single-packet" and exc.exempt_ip_members == ["192.0.2.5"]
    assert [ip.name for ip in exc.exempt_ips] == ["192.0.2.1", "192.0.2.2"]
    assert second.signature_exceptions[0].action == "default"
    records = [r for r in analysis.config.source_inventory if "/profiles/spyware/entry/" in r.source_path and any(s in r.source_path for s in ("mica-engine", "threat-exception"))]
    assert [analysis.accounting.inventory_status(r) for r in records] == ["EXTRACTED", "PARTIAL", "PARTIAL", "EXTRACTED", "PARTIAL", "EXTRACTED", "EXTRACTED", "EXTRACTED"]
    preview = reporter.build_preview(analysis)
    profile = preview["sections"]["anti_spyware_profiles"][0]
    assert profile["inline_cloud_models"][0]["local_deep_learning"] == "yes"
    assert profile["signature_exceptions"][0]["exempt_ips"][0]["name"] == "192.0.2.1"
    coverage = {r["domain"]: r for r in preview["extraction_coverage"]}
    assert coverage["inline_cloud_models"]["typed_objects"] == 3
    assert coverage["spyware_exception_exempt_ip"]["typed_objects"] == 3
    out = BytesIO()
    reporter.export_excel(analysis, out, profile="full")
    workbook = load_workbook(BytesIO(out.getvalue()), read_only=True, data_only=True)
    rows = list(workbook["Anti-Spyware Profiles"].values)
    header = next(row for row in rows if "Inline Cloud Models" in row)
    row = next(row for row in rows if "reset-both" in str(row))
    assert "reset-both" in row[header.index("Inline Cloud Models")]
    assert "192.0.2.1" in row[header.index("Signature Exceptions")]
    rows = list(workbook["Extraction Coverage"].values)
    header = next(row for row in rows if "Source Domain" in row)
    row = next(row for row in rows if "spyware_exception_exempt_ip" in row)
    assert row[header.index("Source Records")] == row[header.index("Typed Objects")] == 3
    second.signature_exceptions.clear()
    assert build_source_accounting(analysis.config, analysis.derived).inventory_status(records[-1]) == "SOURCE_ONLY"
