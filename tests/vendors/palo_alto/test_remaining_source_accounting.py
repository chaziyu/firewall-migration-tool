from io import BytesIO

from openpyxl import load_workbook

from fwmigrate.vendors.palo_alto.export.excel import export_panos_excel
from fwmigrate.vendors.palo_alto.source_accounting import build_source_accounting
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter
from fwmigrate.vendors.palo_alto.web_report import build_panos_preview


SOURCE = """<config><devices><entry name='fw'><deviceconfig><system>
  <ssh><profiles><mgmt-profiles><server-profiles><entry name='ssh-profile'><ciphers><member>aes256-ctr</member></ciphers><password>secret-marker</password></entry></server-profiles></mgmt-profiles></profiles></ssh>
  <update-schedule><threats><recurring><daily><at>01:15</at></daily></recurring></threats></update-schedule>
</system></deviceconfig><network><virtual-router><entry name='vr'><protocol><bgp>
  <enable>no</enable><dampening-profile><entry name='default'><cutoff>1.25</cutoff></entry></dampening-profile>
  <routing-options><graceful-restart><enable>yes</enable></graceful-restart></routing-options>
</bgp></protocol></entry></virtual-router><profiles><zone-protection-profile><entry name='zone'>
  <scan><entry name='scan'><threshold>4</threshold></entry><entry name='scan'><threshold>5</threshold></entry></scan>
</entry></zone-protection-profile></profiles><qos><profile><entry name='qos'>
  <class-bandwidth-type><mbps><class><entry name='class1'><priority>high</priority></entry></class></mbps></class-bandwidth-type>
</entry></profile></qos></network><vsys><entry name='vsys1'><profiles>
  <virus><entry name='av'><decoder><entry name='http'><action>default</action></entry></decoder>
  <mlav-engine-filebased-enabled><entry name='shell'><mlav-policy-action>enable</mlav-policy-action></entry></mlav-engine-filebased-enabled></entry></virus>
  <wildfire-analysis><entry name='wf'><rules><entry name='rule'><analysis>public-cloud</analysis></entry></rules></entry></wildfire-analysis>
  <vulnerability><entry name='vp'><mica-engine-vulnerability-enabled><entry name='sql'><inline-policy-action>alert</inline-policy-action></entry></mica-engine-vulnerability-enabled>
  <threat-exception><entry name='123'><action><default/></action><exempt-ip><entry name='192.0.2.3'/></exempt-ip></entry></threat-exception></entry></vulnerability>
</profiles></entry></vsys></entry></devices></config>"""


def test_nested_sources_and_management_settings_reach_reports():
    analysis = PaloAltoSourceReporter().analyze_source(SOURCE)
    assert not analysis.config.extraction_issues
    system = analysis.config.system_settings[0]
    assert system.ssh["profiles"]["mgmt-profiles"]["server-profiles"]["entry"]["ciphers"]["member"] == "aes256-ctr"
    assert system.update_schedule["threats"]["recurring"]["daily"]["at"] == "01:15"
    assert "secret-marker" not in str(analysis.config.model_dump())
    bgp = analysis.config.virtual_routers[0].bgp
    assert bgp.enable == "no" and bgp.dampening_profiles["entry"]["cutoff"] == "1.25"
    assert bgp.routing_options["graceful-restart"]["enable"] == "yes"
    domains = ("antivirus_decoder", "antivirus_inline_model", "vulnerability_inline_model", "vulnerability_exception",
               "vulnerability_exempt_ip", "wildfire_rule", "zone_protection_scan", "qos_bandwidth_class",
               "bgp_dampening_profile", "system_server_profiles")
    coverage = {row.domain: row for row in analysis.accounting.coverage}
    for domain in domains:
        assert coverage[domain].source_records == coverage[domain].typed_objects > 0
    preview = build_panos_preview(analysis)
    assert "secret-marker" not in str(preview)
    assert preview["sections"]["system_settings"][0]["update_schedule"] == system.update_schedule
    output = BytesIO()
    export_panos_excel(analysis, output, profile="full")
    book = load_workbook(BytesIO(output.getvalue()), read_only=True, data_only=True)
    rows = list(book["System Settings"].values)
    header = next(row for row in rows if "SSH" in row and "Update Schedule" in row)
    row = next(row for row in rows if len(row) > header.index("SSH") and row[header.index("SSH")] and "aes256-ctr" in str(row[header.index("SSH")]))
    assert "01:15" in str(row[header.index("Update Schedule")])
    assert "secret-marker" not in str(rows)
    sheet = list(book["Extraction Coverage"].values)
    header = next(row for row in sheet if "Source Domain" in row)
    excel = {row[header.index("Source Domain")]: dict(zip(header, row)) for row in sheet[sheet.index(header) + 1:] if row[header.index("Source Domain")]}
    for domain in domains:
        assert excel[domain]["Typed Objects"] == coverage[domain].typed_objects
    analysis.config.zone_protection_profiles[0].scan.pop()
    fresh = build_source_accounting(analysis.config, analysis.derived)
    scans = [row for row in analysis.config.source_inventory if row.source_path.endswith("zone-protection-profile/entry/scan/entry")]
    assert [fresh.inventory_status(row) for row in scans] == ["EXTRACTED", "SOURCE_ONLY"]
