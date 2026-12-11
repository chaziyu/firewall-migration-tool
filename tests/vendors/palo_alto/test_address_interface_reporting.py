from io import BytesIO

from openpyxl import load_workbook

from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter


SOURCE = """<config><shared><address>
  <entry name='shared-ref'><ip-netmask>192.0.2.1/24</ip-netmask></entry>
  <entry name='same-value'><ip-netmask>198.51.100.1/24</ip-netmask></entry>
  <entry name='duplicate'><ip-netmask>203.0.113.1/24</ip-netmask></entry>
</address></shared><devices><entry name='fw'><network><interface><ethernet>
  <entry name='ethernet1/1'><layer3><ip><entry name='shared-ref'/><entry name='local-ref'/><entry name='duplicate'/><entry name='198.51.100.1/24'/></ip></layer3></entry>
  <entry name='ethernet1/2'><layer3><ip><entry name='shared-ref'/><entry name='unimported-ref'/></ip></layer3></entry>
</ethernet></interface></network><vsys><entry name='vsys1'><import><network><interface><member>ethernet1/1</member></interface></network></import><address>
  <entry name='local-ref'><ip-netmask>192.0.2.2/24</ip-netmask></entry>
  <entry name='unimported-ref'><ip-netmask>192.0.2.3/24</ip-netmask></entry>
  <entry name='duplicate'><ip-netmask>203.0.113.2/24</ip-netmask></entry>
</address></entry></vsys></entry></devices></config>"""


def test_explicit_address_references_are_reported_without_guessing():
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source(SOURCE)
    before = analysis.config.model_dump(mode="json")
    addresses = reporter.build_preview(analysis)["sections"]["addresses"]
    def interface(name, scope):
        return next(row["associated_interface"] for row in addresses if row["name"] == name and row["scope_type"] == scope)
    assert interface("shared-ref", "shared") == "ethernet1/1, ethernet1/2"
    assert interface("local-ref", "vsys") == "ethernet1/1"
    assert interface("unimported-ref", "vsys") is None
    assert interface("same-value", "shared") is None
    assert interface("duplicate", "shared") is None and interface("duplicate", "vsys") is None
    deferred = reporter.build_preview(analysis, detail_section="addresses")["rows"]
    assert next(row for row in deferred if row["name"] == "shared-ref")["associated_interface"] == "ethernet1/1, ethernet1/2"
    assert any(ref.owner_field == "ipv4_addresses" and ref.status == "SOURCE_ONLY" for ref in analysis.derived.reference_resolutions)
    for profile in ("fast", "full"):
        out = BytesIO()
        reporter.export_excel(analysis, out, profile=profile)
        book = load_workbook(BytesIO(out.getvalue()), read_only=True, data_only=True)
        rows = list(book["Addresses"].values)
        header = next(row for row in rows if "Interface" in row and "Name" in row)
        row = next(row for row in rows if len(row) > header.index("Interface") and row[header.index("Name")] == "shared-ref")
        assert row[header.index("Interface")] == "ethernet1/1, ethernet1/2"
    assert before == analysis.config.model_dump(mode="json")


def test_competing_address_from_other_device_does_not_link_to_interface():
    source = """<config><devices><entry name='fw'><network><interface><tunnel><units>
    <entry name='tunnel.1'><ip><entry name='other-ref'/></ip></entry></units></tunnel></interface></network></entry>
    <entry name='other'><vsys><entry name='vsys1'><address><entry name='other-ref'><ip-netmask>192.0.2.1</ip-netmask></entry></address></entry></vsys></entry></devices></config>"""
    preview = PaloAltoSourceReporter().build_preview(PaloAltoSourceReporter().analyze_source(source))
    assert preview["sections"]["addresses"][0]["associated_interface"] is None


def test_explicit_vsys_import_distinguishes_same_name_in_other_vsys():
    source = SOURCE.replace('</address></entry></vsys>', "</address></entry><entry name='vsys2'><address><entry name='local-ref'><ip-netmask>10.0.0.1</ip-netmask></entry></address></entry></vsys>")
    reporter = PaloAltoSourceReporter()
    addresses = reporter.build_preview(reporter.analyze_source(source))["sections"]["addresses"]
    values = {row["scope_name"]: row["associated_interface"] for row in addresses if row["name"] == "local-ref"}
    assert values == {"vsys1": "ethernet1/1", "vsys2": None}
