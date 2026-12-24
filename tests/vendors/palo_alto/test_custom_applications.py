from io import BytesIO

from openpyxl import load_workbook

from fwmigrate.vendors.palo_alto.export.excel import export_panos_excel
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter
from fwmigrate.vendors.palo_alto.web_report import build_panos_preview


def test_custom_applications_extract_only_from_supported_contexts():
    config = build_panos_config("""<config><shared>
      <application><entry name='custom-a'><category>business-systems</category><subcategory>web-based</subcategory>
        <technology>browser-based</technology><risk>3</risk><description>Example app</description>
        <signature><and-condition><or-condition><member>synthetic-member</member></or-condition></and-condition></signature>
      </entry></application>
      <alg-override><application><entry name='not-an-app'><category>invalid</category></entry></application></alg-override>
    </shared><devices><entry name='panorama'><device-group><entry name='dg-a'>
      <application><entry name='panorama-app'><category>business-systems</category></entry></application>
    </entry></device-group></entry></devices></config>""")

    assert [item.name for item in config.custom_applications] == ["custom-a", "panorama-app"]
    item = config.custom_applications[0]
    assert (item.category, item.subcategory, item.technology, item.risk, item.description) == (
        "business-systems", "web-based", "browser-based", "3", "Example app")
    assert item.signature["and-condition"]["or-condition"] == {"member": "synthetic-member"}
    assert "signature" not in item.raw_extra


def test_custom_application_references_resolve_by_scope_and_keep_predefined_fallback():
    analysis = PaloAltoSourceReporter().analyze_source("""<config><devices><entry name='fw'>
      <vsys><entry name='vsys1'><application>
        <entry name='scoped-app'><category>business</category></entry>
      </application><application-group><entry name='bundle'><members><member>scoped-app</member></members></entry></application-group>
      <rulebase><security><rules><entry name='use-app'><application><member>scoped-app</member><member>web-browsing</member></application></entry></rules></security></rulebase>
      </entry><entry name='vsys2'><application><entry name='scoped-app'><category>other</category></entry></application></entry></vsys>
    </entry></devices></config>""")
    refs = [item for item in analysis.derived.reference_resolutions
            if item.owner_family == "policy" and item.owner_field == "application"]

    assert len(analysis.config.custom_applications) == 2
    custom = next(item for item in refs if item.reference_name == "scoped-app")
    predefined = next(item for item in refs if item.reference_name == "web-browsing")
    group_member = next(item for item in analysis.derived.reference_resolutions
                        if item.owner_family == "application-group" and item.owner_field == "members")
    assert custom.status == "RESOLVED" and custom.expected_family == "application"
    assert custom.target_source_path == "config/devices/entry/vsys/entry/application/entry"
    assert custom.resolved_target_scope.vsys == "vsys1"
    assert predefined.status == "SOURCE_ONLY"
    assert group_member.status == "RESOLVED" and group_member.expected_family == "application"
    preview = build_panos_preview(analysis)
    assert len(preview["sections"]["applications"]) == 2
    coverage = {item["domain"]: item for item in preview["extraction_coverage"]}
    assert coverage["custom_application"]["typed_objects"] == 2


def test_custom_application_and_ipsec_disabled_are_projected_to_full_excel():
    analysis = PaloAltoSourceReporter().analyze_source("""<config><shared>
      <application><entry name='custom-a'><category>business</category><subcategory>web</subcategory>
        <technology>browser</technology><risk>2</risk><description>Example</description></entry></application>
      <network><ipsec><entry name='vpn-a'><disabled>yes</disabled></entry></ipsec></network>
    </shared></config>""")
    output = BytesIO()
    export_panos_excel(analysis, output, profile="full")
    workbook = load_workbook(BytesIO(output.getvalue()), read_only=True, data_only=True)

    applications = list(workbook["Custom Applications"].values)
    app_header = next(row for row in applications if "Name" in row)
    assert "Category" in app_header and "Description" in app_header
    assert any(row[app_header.index("Name")] == "custom-a" for row in applications)
    tunnels = list(workbook["IPsec Tunnels"].values)
    tunnel_header = next(row for row in tunnels if "Disabled" in row)
    tunnel_row = next(row for row in tunnels if "vpn-a" in row)
    assert tunnel_row[tunnel_header.index("Disabled")] == "yes"
