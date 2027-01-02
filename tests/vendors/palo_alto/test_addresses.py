import io

import pytest
from openpyxl import load_workbook

from tests.support.analysis import read_fixture

from fwmigrate.vendors.palo_alto.model.objects.address import PANAddress, PANAddressGroup
from tests.support.palo_alto_semantics import build_semantic_test_view
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter
from fwmigrate.vendors.palo_alto.validation.validator import validate_panos_config


INTERFACE_ADDRESS_SOURCE = """<config><shared><address>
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

NETWORK_REFERENCE_SOURCE = """<config><shared><address>
 <entry name="interface-address"><ip-netmask>192.0.2.1/24</ip-netmask></entry>
 <entry name="route-network"><ip-netmask>198.51.100.0/24</ip-netmask></entry>
 <entry name="next-hop"><ip-netmask>192.0.2.254/32</ip-netmask></entry>
</address></shared><devices><entry name="fw"><network>
 <interface><tunnel><units><entry name="tunnel.1"><ip><entry name="interface-address"/></ip></entry></units></tunnel></interface>
 <virtual-router><entry name="vr"><routing-table><ip><static-route><entry name="route">
 <destination>route-network</destination><nexthop><ip-address>next-hop</ip-address></nexthop>
 </entry></static-route></ip></routing-table></entry></virtual-router>
</network></entry></devices></config>"""


def test_address_and_group_variants_are_extracted_from_source():
    config = build_panos_config(read_fixture("palo_alto/objects.xml"))
    addresses = {item.name: item for item in config.objects.addresses}
    groups = {item.name: item for item in config.objects.address_groups}

    assert addresses["IPv4-Host"].ip_netmask == "10.10.10.50/32"
    assert addresses["External-FQDN"].fqdn == "Api.Example.test"
    assert addresses["Missing-Type"].ip_netmask is None
    assert addresses["Has-Unknown"].raw_extra["future-field"] == "retain-me"
    assert groups["Static-Group"].static_members == ["IPv4-Host"]
    assert groups["Dynamic-Group"].dynamic_filter == "'production' and 'internet-facing'"


def test_address_contract_preserves_explicit_state_scope_inventory_and_redaction(assert_source_contract):
    secret = "address-secret-value"
    config = build_panos_config(
        f"""<config><shared>
          <address>
            <entry name='explicit'><ip-netmask>192.0.2.1/32</ip-netmask><description>no</description><future-field>keep</future-field><future-password>{secret}</future-password></entry>
            <entry name='missing'/>
          </address>
          <address-group><entry name='group'><static><member>explicit</member><future-nested>keep-nested</future-nested></static><future-toggle>no</future-toggle></entry></address-group>
        </shared></config>"""
    )
    explicit, missing = config.objects.addresses
    group = config.objects.address_groups[0]

    assert isinstance(explicit, PANAddress)
    assert isinstance(group, PANAddressGroup)
    assert explicit.ip_netmask == "192.0.2.1/32"
    assert explicit.description == "no"
    assert missing.ip_netmask is None
    assert explicit.raw_extra["future-field"] == "keep"
    assert group.raw_extra["future-toggle"] == "no"
    assert group.raw_extra["nested"]["static"]["future-nested"] == "keep-nested"
    assert explicit.scope.kind == group.scope.kind == "shared"
    assert_source_contract(explicit, config)
    assert_source_contract(group, config)
    assert secret not in str(config.model_dump())


def test_explicit_address_references_are_reported_without_guessing():
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source(INTERFACE_ADDRESS_SOURCE)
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
    assert any(ref.owner_field == "ipv4_addresses" and ref.status == "SOURCE_ONLY" for ref in analysis.relationships.reference_resolutions)
    for profile in ("fast", "full"):
        out = io.BytesIO()
        reporter.export_excel(analysis, out, profile=profile)
        book = load_workbook(io.BytesIO(out.getvalue()), read_only=True, data_only=True)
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
    source = INTERFACE_ADDRESS_SOURCE.replace('</address></entry></vsys>', "</address></entry><entry name='vsys2'><address><entry name='local-ref'><ip-netmask>10.0.0.1</ip-netmask></entry></address></entry></vsys>")
    reporter = PaloAltoSourceReporter()
    addresses = reporter.build_preview(reporter.analyze_source(source))["sections"]["addresses"]
    values = {row["scope_name"]: row["associated_interface"] for row in addresses if row["name"] == "local-ref"}
    assert values == {"vsys1": "ethernet1/1", "vsys2": None}


def test_named_network_addresses_remain_source_only_review_without_mutating_source():
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source(NETWORK_REFERENCE_SOURCE)
    config = analysis.config
    before = config.model_dump(mode="json")
    views = build_semantic_test_view(config)
    validation = validate_panos_config(config, views.relationships, views.transformations)
    references = [item for item in views.reference_resolutions if item.owner_field in {
        "ipv4_addresses", "destination", "nexthop_ip_address",
    }]
    assert len(references) == 3
    assert all(item.status == "SOURCE_ONLY" for item in references)
    assert all(item.reason_code == "NETWORK_ADDRESS_REVIEW" for item in references)
    assert all("require review" in item.resolution_reason for item in references)
    assert not validation.errors
    assert len(validation.warnings) == 3
    assert all("named network address" in item.message for item in validation.warnings)
    assert config.network.interface_units[0].ipv4_addresses == ["interface-address"]
    assert config.routing.virtual_routers[0].static_routes[0].destination == "route-network"
    preview = reporter.build_preview(analysis)
    assert preview["sections"]["routes"][0]["destination"] == "route-network"
    assert all(item["severity"] == "warning" for item in preview["sections"]["validation"])
    for profile in ("fast", "full"):
        output = io.BytesIO()
        reporter.export_excel(analysis, output, profile=profile)
        workbook = load_workbook(output, read_only=True)
        rows = list(workbook["Static Routes - VR"].values)
        route = dict(zip(rows[2], rows[3]))
        assert route["Destination"] == "route-network"
        assert "named network address" in route["Review Reasons"]
        workbook.close()
    assert config.model_dump(mode="json") == before


@pytest.mark.parametrize("replacement", ["missing-object", "192.0.2.999/24"])
def test_missing_names_and_invalid_literals_still_report_errors(replacement):
    analysis = PaloAltoSourceReporter().analyze_source(NETWORK_REFERENCE_SOURCE.replace('name="interface-address"/>', f'name="{replacement}"/>'))
    assert any(issue.domain == "interface" and issue.field == "ipv4_addresses" for issue in analysis.validation.errors)


def test_literal_network_values_keep_the_existing_validation_path():
    source = NETWORK_REFERENCE_SOURCE.replace('name="interface-address"/>', 'name="192.0.2.1/24"/>')
    source = source.replace('<destination>route-network</destination>', '<destination>198.51.100.0/24</destination>')
    source = source.replace('<ip-address>next-hop</ip-address>', '<ip-address>192.0.2.254</ip-address>')
    analysis = PaloAltoSourceReporter().analyze_source(source)
    assert not analysis.validation.issues
    assert not any(item.reason_code == "NETWORK_ADDRESS_REVIEW" for item in analysis.relationships.reference_resolutions)


def test_same_device_objects_require_review_and_other_devices_cannot_satisfy_them():
    source = NETWORK_REFERENCE_SOURCE.replace('<shared><address>', '<devices><entry name="fw"><vsys><entry name="vsys1"><address>')
    source = source.replace('</address></shared><devices><entry name="fw"><network>', '</address></entry></vsys><network>')
    analysis = PaloAltoSourceReporter().analyze_source(source)
    assert len(analysis.validation.warnings) == 3
    assert not analysis.validation.errors
    source = source.replace('<vsys>', '</entry><entry name="other"><vsys>', 1)
    source = source.replace('</vsys><network>', '</vsys></entry><entry name="fw"><network>', 1)
    analysis = PaloAltoSourceReporter().analyze_source(source)
    assert len([issue for issue in analysis.validation.errors if issue.domain in {"interface", "route"}]) == 3


def test_duplicate_and_wrong_type_objects_are_never_treated_as_valid_network_values():
    source = NETWORK_REFERENCE_SOURCE.replace('</address>', '<entry name="interface-address"><fqdn>example.test</fqdn></entry></address>', 1)
    analysis = PaloAltoSourceReporter().analyze_source(source)
    references = [item for item in analysis.relationships.reference_resolutions if item.owner_field == "ipv4_addresses"]
    assert len(references) == 1 and references[0].status == "AMBIGUOUS"
    assert any("named network address" in item.message for item in analysis.validation.warnings)
    source = NETWORK_REFERENCE_SOURCE.replace('<ip-netmask>192.0.2.1/24</ip-netmask>', '<fqdn>example.test</fqdn>')
    analysis = PaloAltoSourceReporter().analyze_source(source)
    assert any(item.owner_field == "ipv4_addresses" and item.status == "SOURCE_ONLY" for item in analysis.relationships.reference_resolutions)
    assert any("address type" in item.message for item in analysis.validation.warnings)
