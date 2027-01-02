from io import BytesIO
import xml.etree.ElementTree as ET
from pathlib import Path

from openpyxl import load_workbook
import pytest
from pydantic import BaseModel

from fwmigrate.vendors.palo_alto.export.excel import export_panos_excel
from fwmigrate.vendors.palo_alto.export.excel_rows import ROW_BUILDERS, _PANExcelContext, _typed_counts
from fwmigrate.vendors.palo_alto.export.excel_schema import SHEET_HEADERS, SHEET_ORDER
from fwmigrate.vendors.palo_alto.extraction.common import source_fields
from fwmigrate.vendors.palo_alto.extraction.context import PANWalkContext
from fwmigrate.vendors.palo_alto.extraction.extractor import extract_typed, registered_typed_collections
from fwmigrate.vendors.palo_alto.extraction.registry import (
    PANSectionSpec,
    get_section_spec,
    match_section_spec,
    register_section,
    registered_section_ids,
    registered_section_specs,
)
from fwmigrate.vendors.palo_alto.model.config import PANOSConfig, get_panos_collection
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter

PANPathSpec = PANSectionSpec
get_path_spec = get_section_spec
match_path_spec = match_section_spec
register_path = register_section
registered_paths = registered_section_ids


EXPECTED_PATHS = {
    "management_profile",
    "address",
    "address_group",
    "default_security_rule",
    "interface_aggregate-ethernet",
    "interface_ethernet",
    "interface_import",
    "interface_loopback",
    "interface_tunnel",
    "interface_unit",
    "ipsec_tunnel",
    "virtual_router_import",
    "interface_vlan",
    "logical_router",
    "nat_rule",
    "schedule",
    "security_profile_group",
    "security_rule",
    "service",
    "service_group",
    "tag",
    "virtual_router",
    "zone",
    "vulnerability_profile", "administrator", "admin_role", "ike_gateway", "ike_crypto_profile",
    "ipsec_crypto_profile", "dhcp_server", "dhcp_interface", "sdwan_interface_profile",
    "sdwan_path_quality_profile", "sdwan_traffic_distribution_profile", "sdwan_saas_quality_profile",
    "sdwan_error_correction_profile", "sdwan_rule", "local_user", "local_user_database",
    "sdwan_interface_profile_cli", "sdwan_path_quality_profile_cli",
    "sdwan_traffic_distribution_profile_cli", "sdwan_saas_quality_profile_cli",
    "sdwan_error_correction_profile_cli",
    "local_user_group", "local_user_group_compat", "group_mapping",
    "globalprotect_portal", "globalprotect_gateway", "globalprotect_portal_selected",
    "globalprotect_gateway_selected", "globalprotect_gateway_tunnel_binding", "administrator_mgt_config",
    "system_settings", "ha_config", "device_setup_setting",
    "qos_rule", "pbf_rule", "decryption_rule", "tunnel_inspect_rule",
    "app_override_rule", "authentication_rule", "dos_rule",
    "application_group", "custom_application", "region", "dynamic_user_group",
    "hip_object", "hip_profile", "external_list", "custom_url_category",
    "data_pattern", "custom_threat_vulnerability", "custom_threat_spyware",
    "antivirus_profile", "anti_spyware_profile", "url_filtering_profile",
    "file_blocking_profile", "wildfire_profile", "data_filtering_profile",
    "dos_protection_profile", "decryption_profile", "log_forwarding_profile",
    "authentication_profile", "authentication_sequence",
    "vlan", "virtual_wire", "gre_tunnel", "dns_proxy",
    "qos_interface", "qos_profile",
    "zone_protection_profile", "monitor_profile", "lldp_profile", "bfd_profile",
    "gp_clientless_app", "gp_clientless_app_group", "gp_mdm",
    "radius_server_profile", "ldap_server_profile", "tacplus_server_profile",
    "kerberos_server_profile", "saml_idp_server_profile", "mfa_server_profile",
    "certificate", "ssl_tls_service_profile",
    "syslog_server_profile", "email_server_profile", "snmptrap_server_profile",
    "http_server_profile", "netflow_server_profile",
    "syslog_server_profile_compat", "email_server_profile_compat",
    "snmptrap_server_profile_compat", "http_server_profile_compat",
    "password_complexity", "password_profile", "user_id_agent",
    "device_object_shared", "device_object_vsys",
    "scp_server_profile", "ssh_server_profile",
    "user_identification", "user_id_collector",
    "log_system_setting", "log_config_setting", "log_threat_setting",
    "log_traffic_setting", "log_wildfire_setting", "log_userid_setting",
    "ssl_decrypt", "certificate_profile", "gp_app_crypto_profile",
}


def test_expected_paths_are_registered():
    assert set(registered_paths()) == EXPECTED_PATHS


def test_duplicate_registration_is_rejected_without_mutating_the_registry():
    before = registered_paths()

    with pytest.raises(ValueError, match="already registered"):
        from fwmigrate.vendors.palo_alto.model.objects.address import PANAddress
        register_path(PANPathSpec("address", (("new-address", "entry"),), "objects.addresses", model_type=PANAddress))
    with pytest.raises(ValueError, match="already registered"):
        from fwmigrate.vendors.palo_alto.model.objects.address import PANAddress
        register_path(PANPathSpec("new-address", (("address", "entry"),), "objects.addresses", model_type=PANAddress))

    assert registered_paths() == before


@pytest.mark.parametrize(
    ("left", "right"),
    [
        ("scalar_fields", "member_list_fields"),
        ("scalar_fields", "entry_list_fields"),
        ("scalar_fields", "nested_fields"),
        ("member_list_fields", "entry_list_fields"),
        ("member_list_fields", "nested_fields"),
        ("entry_list_fields", "nested_fields"),
    ],
)
def test_field_category_overlap_is_rejected(left, right):
    fields = {left: frozenset({"duplicate"}), right: frozenset({"duplicate"})}

    with pytest.raises(ValueError, match="incompatible categories"):
        PANPathSpec("invalid", (("invalid", "entry"),), "objects.invalid", **fields)


def test_field_mapping_is_deterministic_and_immutable():
    spec = get_path_spec("address")

    assert spec is not None
    assert tuple(spec.field_map.items()) == (
        ("ip-netmask", "ip_netmask"),
        ("ip-range", "ip_range"),
        ("ip-wildcard", "ip_wildcard"),
        ("tag", "tags"),
    )
    with pytest.raises(TypeError):
        spec.field_map["fqdn"] = "fqdn"


@pytest.mark.parametrize(
    "path",
    [
        ("config", "shared", "address", "entry"),
        ("config", "devices", "entry", "vsys", "entry", "address", "entry"),
        ("config", "devices", "entry", "device-group", "entry", "address", "entry"),
    ],
)
def test_suffix_matching_works_in_supported_scopes(path):
    assert match_path_spec(path).name == "address"


@pytest.mark.parametrize(
    "path",
    [
        ("config", "shared", "address", "entry", "future", "entry"),
        ("config", "shared", "address", "entry", "future", "address", "entry"),
    ],
)
def test_nested_entries_do_not_match_top_level_specs(path):
    assert match_path_spec(path) is None


def test_interface_import_matches_without_an_entry_element():
    spec = match_path_spec(("config", "devices", "entry", "vsys", "entry", "import", "network", "interface"))

    assert spec is not None
    assert spec.name == "interface_import"


def test_registry_contains_only_source_shape_metadata():
    assert set(PANSectionSpec.__dataclass_fields__) == {
        "section_id",
        "xml_paths",
        "collection_path",
        "model_type",
        "scalar_fields",
        "member_list_fields",
        "entry_list_fields",
        "nested_fields",
        "field_map",
        "extractor",
        "classification",
        "collection_key",
        "mapped_fields",
        "field_readers",
    }


def test_registry_prepares_generic_field_readers_once():
    from fwmigrate.vendors.palo_alto.extraction.registry import get_section_spec

    spec = get_section_spec("tag")
    assert spec is not None
    readers = {reader.target: reader.xml_tags for reader in spec.field_readers}
    assert readers["color"] == ("color",)
    assert readers["comments"] == ("comments",)
    assert spec.field_readers is spec.field_readers


def test_registry_matches_structural_suffixes_and_preserves_model_field_names():
    spec = match_path_spec(("config", "shared", "address", "entry"))
    assert spec is not None
    assert spec.name == "address"
    assert "address" in registered_paths()

    extra, explicit = source_fields(
        ET.fromstring("<entry name='web'><ip-netmask>192.0.2.1/32</ip-netmask><future>keep</future></entry>"),
        spec,
    )
    assert "ip_netmask" in explicit
    assert extra["future"] == "keep"


def test_orchestrator_dispatches_only_the_registered_domain():
    element = ET.fromstring("<entry name='web'><fqdn>web.example.test</fqdn></entry>")
    result = extract_typed(element, ("config", "shared", "address", "entry"), PANWalkContext(), 1)
    assert result is not None
    assert result[0] == "addresses"
    assert result[1].name == "web"


def test_fixture_explicit_fields_use_model_names_only():
    from fwmigrate.vendors.palo_alto.source_builder import build_panos_config

    def check(value):
        if isinstance(value, BaseModel):
            explicit = getattr(value, "explicit_fields", set())
            assert not explicit & {"name", "scope", "source_path", "source_order", "rulebase_position"}
            assert not any("-" in field for field in explicit)
            assert explicit <= set(type(value).model_fields)
            for child in value.__dict__.values():
                check(child)
        elif isinstance(value, dict):
            for child in value.values():
                check(child)
        elif isinstance(value, (list, tuple)):
            for child in value:
                check(child)

    fixture_dir = Path(__file__).parents[2] / "fixtures" / "palo_alto"
    for fixture in fixture_dir.glob("*.xml"):
        check(build_panos_config(fixture.read_text()))


def test_registry_declares_nested_source_shapes_for_phase_schemas():
    service = match_path_spec(("config", "shared", "service", "entry"))
    schedule = match_path_spec(("config", "shared", "schedule", "entry"))
    group = match_path_spec(("config", "shared", "address-group", "entry"))

    assert {"protocol/tcp", "protocol/udp", "protocol/*/port"} <= service.nested_fields
    assert {"schedule-type/recurring", "schedule-type/non-recurring"} <= schedule.nested_fields
    assert {"static", "dynamic"} <= group.nested_fields
    assert not group.entry_list_fields


def test_default_policy_conflicts_preserve_both_source_locations():
    from fwmigrate.vendors.palo_alto.source_builder import build_panos_config

    config = build_panos_config(
        "<config><shared><default-security-rules><rules><entry name='conflict'><disable-server-response-inspection>yes</disable-server-response-inspection><option><disable-server-response-inspection>no</disable-server-response-inspection></option></entry></rules></default-security-rules></shared></config>"
    )
    rule = config.firewall.default_security_rules[0]
    assert rule.disable_server_response_inspection is None
    assert rule.raw_extra["conflicting-source-fields"]["disable-server-response-inspection"]["option"]["disable-server-response-inspection"] == "no"


def test_phase_ten_and_eleven_registry_shapes_are_structural():
    interface = match_path_spec(("config", "devices", "entry", "network", "interface", "ethernet", "entry"))
    nat = match_path_spec(("config", "vsys", "entry", "rulebase", "nat", "rules", "entry"))

    assert interface.name == "interface_ethernet"
    assert {"layer3", "layer2", "virtual-wire", "tap", "ha", "decrypt-mirror"} <= interface.nested_fields
    assert {"from", "to", "source", "destination"} <= nat.member_list_fields
    assert "source-translation/dynamic-ip-and-port" in nat.nested_fields


def test_routing_registry_owns_router_roots_only():
    paths = registered_paths()
    assert "virtual_router" in paths
    assert "logical_router" in paths
    assert not any(name.startswith("static_route") for name in paths)


def test_routing_extracts_nested_order_and_source_shapes():
    from pathlib import Path
    from fwmigrate.vendors.palo_alto.source_builder import build_panos_config

    fixture_dir = Path(__file__).parents[2] / "fixtures" / "palo_alto"
    dynamic = build_panos_config((fixture_dir / "dynamic_routing.xml").read_text())
    router = dynamic.routing.virtual_routers[0]
    peer = router.bgp.peer_groups[0].peers[0]
    area = router.ospf.areas[0]
    rip_interface = router.rip.interfaces[0]

    assert peer.hold_time == "90"
    assert area.area_type == "normal"
    assert router.rip.raw_extra["timers"]["update-interval"] == "30"
    assert rip_interface.raw_extra["auth-profile"] == "rip-auth"

    integrated = build_panos_config((fixture_dir / "integrated_firewall.xml").read_text())
    assert [route.name for route in integrated.routing.virtual_routers[0].static_routes] == ["default"]
    assert "static_routes" not in type(integrated).model_fields


def test_nested_unknowns_stay_with_the_nearest_typed_owner():
    from pathlib import Path
    from fwmigrate.vendors.palo_alto.source_builder import build_panos_config

    fixture_dir = Path(__file__).parents[2] / "fixtures" / "palo_alto"
    services = build_panos_config((fixture_dir / "services.xml").read_text())
    unknown_service = next(item for item in services.objects.services if item.name == "Unknown-Service")
    assert unknown_service.udp.raw_extra["future-protocol"] == "value"
    assert "future-protocol" not in unknown_service.raw_extra

    routing = build_panos_config((fixture_dir / "dynamic_routing.xml").read_text())
    peer = routing.routing.virtual_routers[0].bgp.peer_groups[0].peers[0]
    assert peer.raw_extra["future-peer-field"] == {"keep": "peer-evidence"}
    assert "future-peer-field" not in routing.routing.virtual_routers[0].bgp.raw_extra


def test_inventory_survives_typed_extractor_failure(monkeypatch):
    import fwmigrate.vendors.palo_alto.source_builder as source_builder

    def fail(*args, **kwargs):
        raise RuntimeError("typed extraction failure")

    monkeypatch.setattr(source_builder, "extract_typed", fail)
    config = source_builder.build_panos_config(
        "<config><shared><future-policy><rules><entry name='future'><material>retain-me</material></entry></rules></future-policy></shared></config>"
    )

    assert config.source_inventory[0].name == "future"
    assert "retain-me" in config.source_inventory[0].raw_xml
    assert config.unknown_paths == ["config/shared/future-policy/rules/entry"]


def test_compatibility_suffixes_do_not_type_unrelated_user_or_gateway_entries():
    assert match_path_spec(("config", "shared", "future-feature", "user", "entry")) is None
    assert match_path_spec(("config", "shared", "future-feature", "gateway", "entry")) is None

    local_user = match_path_spec(("config", "shared", "local-user-database", "user", "entry"))
    portal = match_path_spec(("config", "shared", "network", "global-protect", "portal", "entry"))
    gateway = match_path_spec(("config", "shared", "network", "global-protect", "gateway", "entry"))

    assert local_user is not None and local_user.name == "local_user_database"
    assert portal is not None and portal.name == "globalprotect_portal"
    assert gateway is not None and gateway.name == "globalprotect_gateway"


def test_unknown_wrapper_does_not_reinterpret_nested_known_suffix_as_typed_source():
    from fwmigrate.vendors.palo_alto.source_builder import build_panos_config

    path = ("config", "shared", "future-feature", "address", "entry")
    assert match_path_spec(path) is None

    config = build_panos_config(
        "<config><shared><future-feature><address>"
        "<entry name='unexpected'><ip-netmask>192.0.2.10/32</ip-netmask></entry>"
        "</address></future-feature></shared></config>"
    )

    assert config.objects.addresses == []
    record = next(item for item in config.source_inventory if item.name == "unexpected")
    assert record.source_path.endswith("future-feature/address/entry")


def test_ha_path_monitoring_virtual_router_entry_is_not_typed_as_network_router():
    from fwmigrate.vendors.palo_alto.source_builder import build_panos_config

    config = build_panos_config(
        """<config><devices><entry name='fw'><deviceconfig><high-availability>
          <monitoring><path-monitoring><path-group><virtual-router>
            <entry name='ha-monitor-vr'><failure-condition>any</failure-condition></entry>
          </virtual-router></path-group></path-monitoring></monitoring>
        </high-availability></deviceconfig></entry></devices></config>"""
    )

    assert config.routing.virtual_routers == []
    record = next(item for item in config.source_inventory if item.name == "ha-monitor-vr")
    assert "high-availability/monitoring/path-monitoring/path-group/virtual-router/entry" in record.source_path


def test_registered_collections_are_unique_and_initialized():
    names = list(registered_typed_collections())
    assert len(names) == len(set(names))
    config = PANOSConfig()
    assert all(isinstance(get_panos_collection(config, name), list) for name in names)


@pytest.mark.parametrize(
    ("xml", "collection", "object_name"),
    (
        ("<tag><entry name='tag-1'/></tag>", "tags", "tag-1"),
        ("<address><entry name='address-1'><ip-netmask>192.0.2.1</ip-netmask></entry></address>", "addresses", "address-1"),
        ("<schedule><entry name='schedule-1'/></schedule>", "schedules", "schedule-1"),
        ("<network><dhcp><interface><entry name='dhcp-if'><mode>auto</mode></entry></interface></dhcp></network>", "dhcp_servers", "dhcp-if"),
        ("<network><sdwan><rules><entry name='sdwan-rule-1'><description>typed</description></entry></rules></sdwan></network>", "sdwan_rules", "sdwan-rule-1"),
        ("<network><ike><gateway><entry name='ike-gateway-1'><ike-version>ikev2</ike-version></entry></gateway></ike></network>", "ike_gateways", "ike-gateway-1"),
        ("<network><global-protect><portal><entry name='gp-portal-1'/></portal></global-protect></network>", "globalprotect_portals", "gp-portal-1"),
    ),
)
def test_representative_source_paths_reach_typed_collections(xml, collection, object_name):
    config = build_panos_config(f"<config><shared>{xml}</shared></config>")
    assert [item.name for item in get_panos_collection(config, collection)] == [object_name]


def test_registered_typed_collections_are_unique_and_deterministic():
    collections = registered_typed_collections()
    assert collections == tuple(sorted(set(collections)))
    assert collections == tuple(
        sorted(
            {
                spec.resolved_collection_key
                for spec in registered_section_specs()
                if spec.classification == "typed" and spec.resolved_collection_key is not None
            }
        )
    )


def test_registered_paths_are_represented_in_coverage_counts():
    analysis = PaloAltoSourceReporter().analyze_source("<config><shared /></config>")
    typed_sections = {
        spec.section_id
        for spec in registered_section_specs()
        if spec.classification == "typed"
    }
    assert typed_sections <= {item.domain for item in analysis.accounting.coverage}


def test_coverage_counts_include_new_typed_domains():
    analysis = PaloAltoSourceReporter().analyze_source("""<config><shared><network>
      <dhcp><entry name='dhcp-main'/></dhcp>
      <sdwan><rules><entry name='rule-main'/></rules></sdwan>
      <global-protect><portal><entry name='portal-main'/></portal></global-protect>
    </network></shared></config>""")

    counts = _typed_counts(_PANExcelContext(analysis))
    assert counts["dhcp_server"] == 1
    assert counts["sdwan_rule"] == 1
    assert counts["globalprotect_portal"] == 1


def test_crypto_profiles_are_counted_in_registered_source_domains():
    analysis = PaloAltoSourceReporter().analyze_source("""<config><shared><network><ike><crypto-profiles>
      <ike-crypto-profiles><entry name='ike'/></ike-crypto-profiles>
      <ipsec-crypto-profiles><entry name='ipsec'/></ipsec-crypto-profiles>
    </crypto-profiles></ike></network></shared></config>""")
    context = _PANExcelContext(analysis)
    for domain in ("ike_crypto_profile", "ipsec_crypto_profile"):
        assert (context.source_domains[domain], context.extracted_domains[domain]) == (1, 1)
        assert _typed_counts(context)[domain] == 1


def test_source_builder_initializes_all_registered_collections():
    config = build_panos_config("<config />")
    assert all(isinstance(get_panos_collection(config, collection), list) for collection in registered_typed_collections())


def test_registered_source_path_reaches_expected_collection():
    config = build_panos_config(
        "<config><shared><tag><entry name='production'><color>red</color><comments>keep</comments></entry></tag></shared></config>"
    )
    assert config.objects.tags[0].name == "production"
    assert config.objects.tags[0].color == "red"


def test_active_excel_sheets_have_headers_and_row_generation_paths():
    assert set(SHEET_ORDER) <= set(SHEET_HEADERS)
    assert set(SHEET_ORDER) - {"Summary"} <= set(ROW_BUILDERS)


def test_tags_sheet_is_active_and_exports_rows():
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source(
        "<config><shared><tag><entry name='production'><color>red</color><comments>keep</comments></entry></tag></shared></config>"
    )
    output = BytesIO()
    export_panos_excel(analysis, output)
    workbook = load_workbook(BytesIO(output.getvalue()), data_only=True)
    sheet = workbook["Tags"]
    headers = {cell.value: cell.column for cell in sheet[3]}
    assert sheet.cell(4, headers["Name"]).value == "production"
    assert sheet.cell(4, headers["Color"]).value == "red"
    assert sheet.cell(4, headers["Comments"]).value == "keep"
