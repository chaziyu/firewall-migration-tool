from io import BytesIO

from openpyxl import load_workbook

from fwmigrate.vendors.palo_alto.export.excel import export_panos_excel
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter
from fwmigrate.vendors.palo_alto.web_report import build_panos_preview


SOURCE = """<config><devices><entry name='fw'><network><profiles>
<zone-protection-profile><entry name='zp'><discard-ip-frag>no</discard-ip-frag>
<net-inspection><rule>test</rule></net-inspection><scan><entry name='scan'><threshold>4</threshold></entry></scan>
</entry></zone-protection-profile></profiles></network><vsys><entry name='vsys1'>
<zone><entry name='inside'><zone-protection-profile>zp</zone-protection-profile></entry></zone>
<application><entry name='app'><default><port><member>tcp/443</member></port></default>
<tunnel-other-application>yes</tunnel-other-application></entry></application>
<profiles><virus><entry name='av'><decoder><entry name='http'><action>default</action></entry></decoder>
<mlav-engine-filebased-enabled><entry name='Shell'><mlav-policy-action>enable</mlav-policy-action></entry></mlav-engine-filebased-enabled>
<wfrt-hold-mode>yes</wfrt-hold-mode></entry></virus>
<vulnerability><entry name='vuln'><rules><entry name='rule'><cve><member>any</member></cve></entry></rules>
<mica-engine-vulnerability-enabled><entry name='SQL'><inline-policy-action>alert</inline-policy-action></entry></mica-engine-vulnerability-enabled>
<threat-exception><entry name='123'><exempt-ip><entry name='192.0.2.1'/><member>192.0.2.2</member><entry><future>retain</future></entry></exempt-ip></entry></threat-exception>
</entry></vulnerability></profiles></entry></vsys></entry></devices></config>"""


def test_vulnerability_zone_and_security_evidence_reaches_reports():
    analysis = PaloAltoSourceReporter().analyze_source(SOURCE)
    config = analysis.config
    assert not config.extraction_issues
    profile = config.vulnerability_profiles[0]
    assert profile.rules[0].cves == ["any"]
    assert profile.exceptions[0].exempt_ips == ["192.0.2.1", "192.0.2.2"]
    assert "future" in str(profile.exceptions[0].raw_extra)
    assert profile.inline_models[0]["name"] == "SQL"
    ref = next(r for r in analysis.derived.reference_resolutions if r.owner_field == "zone_protection_profile")
    assert ref.status == "RESOLVED" and ref.resolved_target_scope.kind == "device"
    assert config.custom_applications[0].default["port"]["member"] == "tcp/443"
    assert config.antivirus_profiles[0].inline_file_models[0]["name"] == "Shell"
    assert config.zone_protection_profiles[0].discard_ip_frag == "no"
    preview = build_panos_preview(analysis)
    assert preview["sections"]["applications"][0]["default"]["port"]["member"] == "tcp/443"
    output = BytesIO()
    export_panos_excel(analysis, output, profile="full")
    book = load_workbook(BytesIO(output.getvalue()), read_only=True, data_only=True)
    for sheet, expected in (("Custom Applications", "Default"), ("Antivirus Profiles", "Inline File Models"),
                            ("Zone Protection Profiles", "Network Inspection"), ("Vulnerability Profiles", "Inline Models"),
                            ("Vulnerability Rules", "CVEs")):
        assert any(expected in row for row in book[sheet].values)


def test_zone_protection_never_resolves_other_device():
    source = SOURCE.replace("<network><profiles>", "<network><profiles>", 1).replace(
        "</network><vsys>", "</network></entry><entry name='other'><vsys>", 1)
    analysis = PaloAltoSourceReporter().analyze_source(source)
    ref = next(r for r in analysis.derived.reference_resolutions if r.owner_field == "zone_protection_profile")
    assert ref.status == "UNRESOLVED"


def test_zone_protection_duplicate_same_device_is_ambiguous():
    source = SOURCE.replace("</zone-protection-profile>", "<entry name='zp'/></zone-protection-profile>", 1)
    analysis = PaloAltoSourceReporter().analyze_source(source)
    ref = next(r for r in analysis.derived.reference_resolutions if r.owner_field == "zone_protection_profile")
    assert ref.status == "AMBIGUOUS"


def test_security_rule_inspection_option_preserves_conflict_and_unknowns():
    source = """<config><devices><entry name='fw'><vsys><entry name='vsys1'>
    <rulebase><security><rules>
      <entry name='nested'><option><disable-server-response-inspection>no</disable-server-response-inspection><future>keep</future></option></entry>
      <entry name='conflict'><disable-server-response-inspection>yes</disable-server-response-inspection><option><disable-server-response-inspection>no</disable-server-response-inspection></option></entry>
    </rules></security></rulebase></entry></vsys></entry></devices></config>"""
    config = PaloAltoSourceReporter().analyze_source(source).config
    nested, conflict = config.security_rules
    assert nested.disable_server_response_inspection == "no"
    assert "future" in str(nested.raw_extra)
    assert conflict.disable_server_response_inspection is None
    assert "conflicting-source-fields" in conflict.raw_extra
