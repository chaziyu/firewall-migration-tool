
from fwmigrate.vendors.palo_alto.model.objects.address import PANAddress, PANAddressGroup
from fwmigrate.vendors.palo_alto.model.vpn.globalprotect import (
    PANGlobalProtectGateway,
    PANGlobalProtectGatewayClientAuth,
)
from fwmigrate.vendors.palo_alto.model.identity.authentication import (
    PANAuthenticationProfile,
    PANAuthenticationSequence,
)
from fwmigrate.vendors.palo_alto.model.network.interface import PANInterface, PANInterfaceUnit
from fwmigrate.vendors.palo_alto.model.identity.users import PANLocalUser, PANLocalUserGroup
from fwmigrate.vendors.palo_alto.model.nat.rule import PANNATRule
from fwmigrate.vendors.palo_alto.model.nat.translation import (
    PANDestinationTranslation,
    PANDynamicDestinationTranslation,
    PANDynamicIPAndPortTranslation,
)
from fwmigrate.vendors.palo_alto.model.network.sdwan import PANSDWANInterfaceProfile, PANSDWANRule
from fwmigrate.vendors.palo_alto.model.objects.service import PANService
from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from fwmigrate.vendors.palo_alto.model.objects.config import PANObjectConfig
from fwmigrate.vendors.palo_alto.model.objects.tag import PANTag
from fwmigrate.vendors.palo_alto.model.network.zone import PANZone
from fwmigrate.vendors.palo_alto.relationships.references import resolve_references
from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope
from fwmigrate.vendors.palo_alto.model.common.source_identity import PANSourceRecord
from fwmigrate.vendors.palo_alto.model.security.profiles import PANSecurityProfileGroup
from fwmigrate.vendors.palo_alto.validation.validator import validate_panos_config
from tests.support.palo_alto_semantics import build_semantic_test_view
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter


def test_reference_resolution_reports_missing_references_without_repairing_source():
    result = PaloAltoSourceReporter().analyze_source("""<config><shared><rulebase><security><rules>
      <entry name='missing-reference'><source><member>missing-x</member></source></entry>
    </rules></security></rulebase></shared></config>""")
    rule = result.config.firewall.security_rules[0]
    relationship = next(item for item in result.relationships.reference_resolutions if item.reference_name == "missing-x")
    assert rule.source == ["missing-x"]
    assert relationship.status == "UNRESOLVED"
    assert any(item.severity == "error" and "missing-x" in item.message for item in result.validation.issues)
    assert result.config.objects.addresses == []
    assert rule.source == ["missing-x"]


def test_predefined_edls_and_vulnerability_profiles_remain_source_only():
    source = """<config><shared><profile-group><entry name="profiles"><vulnerability>
      <member>strict</member><member>missing-custom-profile</member>
    </vulnerability></entry></profile-group><rulebase><security><rules><entry name="rule">
      <source><member>panw-highrisk-ip-list</member><member>panw-known-ip-list</member>
      <member>panw-bulletproof-ip-list</member><member>panw-torexit-ip-list</member><member>panw-typo-ip-list</member></source>
      <profile-setting><profiles><vulnerability><member>default</member></vulnerability></profiles></profile-setting>
    </entry></rules></security></rulebase></shared></config>"""
    analysis = PaloAltoSourceReporter().analyze_source(source)
    references = {item.reference_name: item for item in analysis.relationships.reference_resolutions}
    for name in ('panw-highrisk-ip-list', 'panw-known-ip-list', 'panw-bulletproof-ip-list', 'panw-torexit-ip-list', 'default', 'strict'):
        assert references[name].status == "SOURCE_ONLY"
        assert "predefined" in references[name].resolution_reason
    assert references['panw-typo-ip-list'].status == 'UNRESOLVED'
    assert references['missing-custom-profile'].status == 'UNRESOLVED'
    assert len(analysis.validation.errors) == 2
    assert analysis.config.security.vulnerability_profiles == []
    assert analysis.config.objects.addresses == []
    explicit = source.replace('<shared>', '<shared><address><entry name="panw-bulletproof-ip-list"><ip-netmask>192.0.2.0/24</ip-netmask></entry></address><profiles><vulnerability><entry name="default"/></vulnerability></profiles>')
    analysis = PaloAltoSourceReporter().analyze_source(explicit)
    references = {item.reference_name: item for item in analysis.relationships.reference_resolutions}
    assert references['panw-bulletproof-ip-list'].status == 'RESOLVED'
    assert references['default'].status == 'RESOLVED'
    ambiguous = explicit.replace('<address>', '<address><entry name="panw-bulletproof-ip-list"><ip-netmask>198.51.100.0/24</ip-netmask></entry>', 1)
    analysis = PaloAltoSourceReporter().analyze_source(ambiguous)
    assert next(item for item in analysis.relationships.reference_resolutions if item.reference_name == 'panw-bulletproof-ip-list').status == 'AMBIGUOUS'


def test_source_only_target_is_reviewed_but_missing_target_is_error():
    shared = PANSourceScope(kind="shared", name="shared")
    from fwmigrate.vendors.palo_alto.model.security.config import PANSecurityConfig
    config = PANOSConfig(scopes=[shared], security=PANSecurityConfig(security_profile_groups=[PANSecurityProfileGroup(name="group", scope=shared, vulnerability=["visible", "missing"])]),
                        source_inventory=[PANSourceRecord(kind="vulnerability", source_path="config/shared/profiles/vulnerability/entry", name="visible", scope=shared)])
    resolutions, _ = resolve_references(config)
    assert [(item.reference_name, item.status) for item in resolutions] == [("visible", "SOURCE_ONLY"), ("missing", "UNRESOLVED")]
    assert resolutions[0].reason_code == "EXTRACTION_INCOMPLETE"
    derived = build_semantic_test_view(config)
    issues = validate_panos_config(config, derived.relationships, derived.transformations).issues
    assert any(item.severity == "warning" and "visible" in item.message for item in issues)
    assert any(item.severity == "error" and "missing" in item.message for item in issues)


def test_source_only_child_and_typed_parent_are_selected_together():
    from fwmigrate.vendors.palo_alto.model.common.source_identity import PANSourceRecord
    from fwmigrate.vendors.palo_alto.relationships.references.index import build_reference_index
    from fwmigrate.vendors.palo_alto.relationships.references.resolver import resolve_reference

    parent = PANSourceScope(kind="device-group", name="parent")
    child = PANSourceScope(kind="device-group", name="child", parent_device_group="parent")
    owner = PANAddressGroup(name="group", source_path="address-group", scope=child)
    config = PANOSConfig(
        scopes=[parent, child],
        objects=PANObjectConfig(addresses=[
            PANAddress(name="server", source_path="config/devices/entry/device-group/entry/address/entry", scope=parent)
        ]),
        source_inventory=[PANSourceRecord(
            kind="address", source_path="config/devices/entry/device-group/entry/address/entry",
            name="server", scope=child, record_id=71,
        )],
    )

    result = resolve_reference(
        build_reference_index(config), owner, "members", "server", ("address",),
        owner_family="address-group",
    )
    assert result.status == "AMBIGUOUS"
    assert "typed and source-only" in result.resolution_reason


def test_dependency_graph_keys_confirmed_edges_by_source_record_id_only():
    from fwmigrate.vendors.palo_alto.relationships.dependencies.graph import build_dependency_graph, node_key
    from fwmigrate.vendors.palo_alto.relationships.models import PANReferenceResolution

    shared = PANSourceScope(kind="shared", name="shared")
    first = PANReferenceResolution(
        status="RESOLVED", owner_name="group", owner_field="static_members", reference_name="host",
        expected_family="address", source_scope=shared, resolved_target_scope=shared,
        owner_family="address-group", owner_source_record_id=11, target_source_record_id=12,
    )
    second = PANReferenceResolution(
        status="RESOLVED", owner_name="group", owner_field="static_members", reference_name="host",
        expected_family="address", source_scope=shared, resolved_target_scope=shared,
        owner_family="address-group", owner_source_record_id=21, target_source_record_id=22,
    )
    ambiguous = PANReferenceResolution(
        status="AMBIGUOUS", owner_name="group", owner_field="static_members", reference_name="host",
        expected_family="address", source_scope=shared, owner_family="address-group",
        owner_source_record_id=31,
    )
    graph = build_dependency_graph((first, second, ambiguous))
    assert node_key("address-group", "shared:shared", "group", 11) in graph.node_ids
    assert node_key("address-group", "shared:shared", "group", 21) in graph.node_ids
    assert node_key("address-group", "shared:shared", "group", 31) not in graph.node_ids


def test_dependency_graph_keeps_unreferenced_indexed_objects_as_nodes():
    from fwmigrate.vendors.palo_alto.model.objects.config import PANObjectConfig
    from fwmigrate.vendors.palo_alto.relationships.dependencies.graph import build_dependency_graph, node_key
    from fwmigrate.vendors.palo_alto.relationships.references.index import build_reference_index

    shared = PANSourceScope(kind="shared", name="shared")
    config = PANOSConfig(objects=PANObjectConfig(addresses=[
        PANAddress(name="unreferenced", source_path="config/shared/address/entry", scope=shared, source_record_id=90)
    ]))
    graph = build_dependency_graph((), build_reference_index(config))
    assert node_key("address", "shared:shared", "unreferenced", 90) in graph.node_ids


def test_sdwan_local_user_and_globalprotect_reference_semantics():
    shared = PANSourceScope(kind="shared", name="shared")
    rule_scope = PANSourceScope(kind="device-group", name="child", parent_device_group="parent")
    parent = PANSourceScope(kind="device-group", name="parent")
    rule = PANSDWANRule(
        name="sdwan-rule",
        scope=rule_scope,
        from_zones=["shared-zone"],
        to_zones=["missing-zone"],
        source=["shared-address"],
        destination=["ambiguous"],
        service=["shared-service"],
        tags=["shared-tag"],
        source_user=["domain-user"],
        application=["web-browsing"],
    )
    from fwmigrate.vendors.palo_alto.model.identity.config import PANIdentityConfig
    from fwmigrate.vendors.palo_alto.model.network.config import PANNetworkConfig
    from fwmigrate.vendors.palo_alto.model.objects.config import PANObjectConfig
    from fwmigrate.vendors.palo_alto.model.vpn.config import PANVPNConfig
    resolutions, _ = resolve_references(PANOSConfig(
        scopes=[shared, parent, rule_scope],
        objects=PANObjectConfig(
            addresses=[PANAddress(name="shared-address", source_path="address", scope=shared), PANAddress(name="ambiguous", source_path="address", scope=shared)],
            address_groups=[PANAddressGroup(name="ambiguous", source_path="address-group", scope=shared)],
            services=[PANService(name="shared-service", source_path="service", scope=shared)],
            tags=[PANTag(name="shared-tag", scope=shared)],
        ),
        network=PANNetworkConfig(
            zones=[PANZone(name="shared-zone", source_path="zone", scope=shared)],
            sdwan_rules=[rule],
        ),
        identity=PANIdentityConfig(
            local_users=[PANLocalUser(name="local-user", scope=parent)],
            local_user_groups=[PANLocalUserGroup(name="local-group", scope=rule_scope, members=["local-user", "external-group"])],
        ),
        vpn=PANVPNConfig(
            globalprotect_gateways=[PANGlobalProtectGateway(name="gateway", scope=rule_scope, certificate_profile="cert", ssl_tls_service_profile="tls", client_authentication=[PANGlobalProtectGatewayClientAuth(authentication_profile="auth")])],
        ),
    ))
    by_field = {(item.owner_field, item.reference_name): item for item in resolutions}
    assert by_field[("from_zones", "shared-zone")].status == "RESOLVED"
    assert by_field[("to_zones", "missing-zone")].status == "UNRESOLVED"
    assert by_field[("destination", "ambiguous")].status == "AMBIGUOUS"
    assert by_field[("source_user", "domain-user")].status == "SOURCE_ONLY"
    assert by_field[("application", "web-browsing")].status == "SOURCE_ONLY"
    assert by_field[("members", "local-user")].status == "RESOLVED"
    assert by_field[("members", "external-group")].status == "UNRESOLVED"
    assert by_field[("certificate_profile", "cert")].status == "SOURCE_ONLY"
    assert by_field[("ssl_tls_service_profile", "tls")].status == "SOURCE_ONLY"
    assert by_field[("client_authentication.authentication_profile", "auth")].status == "SOURCE_ONLY"


def test_address_nat_sdwan_and_zone_references_are_in_relationships():
    scope = PANSourceScope(kind="shared", name="shared")
    source = PANAddress(name="source-object", source_path="address", scope=scope)
    destination = PANAddress(name="destination-object", source_path="address-dest", scope=scope)
    profile = PANSDWANInterfaceProfile(name="wan-profile", scope=scope)
    address = PANAddress(name="tagged-address", source_path="address-tagged", scope=scope, tags=["tag-missing"])
    nat = PANNATRule(name="nat", source_path="nat", scope=scope,
                     source_translation=PANDynamicIPAndPortTranslation(translated_addresses=["source-object", "192.0.2.1"]),
                     destination_translation=PANDestinationTranslation(translated_address="destination-object"),
                     dynamic_destination_translation=PANDynamicDestinationTranslation(translated_addresses=["destination-object"]))
    interface = PANInterface(name="ethernet1/1", source_path="interface", scope=scope, sdwan_interface_profile="wan-profile")
    unit = PANInterfaceUnit(name="ethernet1/1.10", source_path="unit", scope=scope, sdwan_interface_profile="missing-profile")
    zone = PANZone(name="inside", source_path="zone", scope=scope, zone_protection_profile="protection")
    from fwmigrate.vendors.palo_alto.model.nat.config import PANNATConfig
    from fwmigrate.vendors.palo_alto.model.network.config import PANNetworkConfig
    from fwmigrate.vendors.palo_alto.model.objects.config import PANObjectConfig
    resolutions, _ = resolve_references(PANOSConfig(
        scopes=[scope],
        objects=PANObjectConfig(addresses=[source, destination, address], tags=[]),
        nat=PANNATConfig(rules=[nat]),
        network=PANNetworkConfig(interfaces=[interface], interface_units=[unit], sdwan_interface_profiles=[profile], zones=[zone]),
    ))
    found = {(item.owner_family, item.owner_name, item.owner_field, item.reference_name): item for item in resolutions}
    assert found[("address", "tagged-address", "tags", "tag-missing")].status == "UNRESOLVED"
    assert found[("nat", "nat", "source_translation.translated_addresses", "source-object")].status == "RESOLVED"
    assert found[("nat", "nat", "source_translation.translated_addresses", "192.0.2.1")].status == "SOURCE_ONLY"
    assert found[("nat", "nat", "destination_translation.translated_address", "destination-object")].status == "RESOLVED"
    assert found[("nat", "nat", "dynamic_destination_translation.translated_addresses", "destination-object")].status == "RESOLVED"
    assert found[("interface", "ethernet1/1", "sdwan_interface_profile", "wan-profile")].status == "RESOLVED"
    assert found[("interface", "ethernet1/1.10", "sdwan_interface_profile", "missing-profile")].status == "UNRESOLVED"
    protection = found[("zone", "inside", "zone_protection_profile", "protection")]
    assert protection.status == "SOURCE_ONLY" and protection.expected_family == "zone-protection-profile"


def test_country_regions_are_source_only_and_explicit_region_source_wins():
    result = PaloAltoSourceReporter().analyze_source("""<config><shared>
      <region><entry name='US'><address><member>192.0.2.0/24</member></address></entry></region>
      <rulebase><security><rules><entry name='region-policy'>
        <from><member>any</member></from><to><member>any</member></to>
        <source><member>US</member><member>DE</member><member>XX</member></source>
        <destination><member>any</member></destination><action>allow</action>
      </entry></rules></security></rulebase>
    </shared></config>""")

    resolutions = {
        item.reference_name: item
        for item in result.relationships.reference_resolutions
        if item.owner_name == "region-policy" and item.owner_field == "source"
    }
    assert resolutions["US"].status == "SOURCE_ONLY"
    assert resolutions["US"].expected_family == "region"
    assert resolutions["US"].resolution_reason == "source-only PAN-OS region object"
    assert resolutions["US"].target_source_path is not None
    assert resolutions["DE"].status == "SOURCE_ONLY"
    assert resolutions["DE"].expected_family == "region"
    assert resolutions["DE"].resolution_reason == "PAN-OS predefined country region"
    assert resolutions["XX"].status == "UNRESOLVED"


def test_globalprotect_authentication_accepts_profile_or_sequence_with_scope_and_ambiguity():
    shared = PANSourceScope(kind="shared", name="shared")
    device = PANSourceScope(kind="device", name="fw")
    other_device = PANSourceScope(kind="device", name="other-fw")
    gateways = [
        PANGlobalProtectGateway(name="profile-ref", scope=device, client_authentication=[PANGlobalProtectGatewayClientAuth(authentication_profile="profile")]),
        PANGlobalProtectGateway(name="sequence-ref", scope=device, client_authentication=[PANGlobalProtectGatewayClientAuth(authentication_profile="sequence")]),
        PANGlobalProtectGateway(name="missing-ref", scope=device, client_authentication=[PANGlobalProtectGatewayClientAuth(authentication_profile="missing")]),
        PANGlobalProtectGateway(name="collision-ref", scope=device, client_authentication=[PANGlobalProtectGatewayClientAuth(authentication_profile="collision")]),
        PANGlobalProtectGateway(name="scope-ref", scope=device, client_authentication=[PANGlobalProtectGatewayClientAuth(authentication_profile="hidden")]),
    ]
    from fwmigrate.vendors.palo_alto.model.identity.config import PANIdentityConfig
    from fwmigrate.vendors.palo_alto.model.vpn.config import PANVPNConfig
    config = PANOSConfig(
        scopes=[shared, device, other_device],
        vpn=PANVPNConfig(globalprotect_gateways=gateways),
        identity=PANIdentityConfig(
            authentication_profiles=[
                PANAuthenticationProfile(name="profile", scope=shared),
                PANAuthenticationProfile(name="collision", scope=shared),
                PANAuthenticationProfile(name="hidden", scope=other_device),
            ],
            authentication_sequences=[
                PANAuthenticationSequence(name="sequence", scope=shared),
                PANAuthenticationSequence(name="collision", scope=shared),
            ],
        ),
    )
    resolutions, _ = resolve_references(config)
    by_owner = {item.owner_name: item for item in resolutions if item.owner_field == "client_authentication.authentication_profile"}

    assert by_owner["profile-ref"].status == "RESOLVED"
    assert by_owner["profile-ref"].expected_family == "authentication-profile"
    assert by_owner["sequence-ref"].status == "RESOLVED"
    assert by_owner["sequence-ref"].expected_family == "authentication-sequence"
    assert by_owner["missing-ref"].status == "UNRESOLVED"
    assert by_owner["collision-ref"].status == "AMBIGUOUS"
    assert by_owner["scope-ref"].status == "UNRESOLVED"


def test_selected_reference_edges_include_direct_profiles_tags_users_and_interfaces():
    result = PaloAltoSourceReporter().analyze_source("""<config><shared>
      <tag><entry name='tag-a'/></tag>
      <address-group><entry name='ag'><tag><member>tag-a</member></tag></entry></address-group>
      <service><entry name='svc'><tag><member>tag-a</member></tag></entry></service>
      <service-group><entry name='sg'><tag><member>tag-a</member></tag></entry></service-group>
      <profiles><vulnerability><entry name='vuln-a'/></vulnerability></profiles>
      <local-user-database><user><entry name='alice'/></user></local-user-database>
      <network><interface><ethernet><entry name='ethernet1/1'/></ethernet></interface></network>
      <zone><entry name='inside'><network><layer3><member>ethernet1/1</member></layer3><log-setting>zone-log</log-setting></network></entry></zone>
      <rulebase>
        <security><rules><entry name='policy'>
          <source-user><member>alice</member></source-user><tag><member>tag-a</member></tag><log-setting>policy-log</log-setting>
          <profile-setting><profiles><vulnerability><member>vuln-a</member></vulnerability><virus><member>av-a</member></virus></profiles></profile-setting>
        </entry></rules></security>
        <nat><rules><entry name='nat'>
          <tag><member>tag-a</member></tag><to-interface>ethernet1/1</to-interface>
          <source-translation><dynamic-ip-and-port><interface-address><interface>ethernet1/1</interface></interface-address></dynamic-ip-and-port></source-translation>
        </entry></rules></nat>
      </rulebase>
    </shared></config>""")

    found = {
        (item.owner_family, item.owner_name, item.owner_field, item.reference_name): item
        for item in result.relationships.reference_resolutions
    }
    assert found[("address-group", "ag", "tags", "tag-a")].status == "RESOLVED"
    assert found[("service", "svc", "tags", "tag-a")].status == "RESOLVED"
    assert found[("service-group", "sg", "tags", "tag-a")].status == "RESOLVED"
    assert found[("policy", "policy", "source_user", "alice")].status == "RESOLVED"
    assert found[("policy", "policy", "profile_setting.profiles.vulnerability", "vuln-a")].status == "RESOLVED"
    assert found[("policy", "policy", "profile_setting.profiles.virus", "av-a")].status == "SOURCE_ONLY"
    assert found[("policy", "policy", "log_setting", "policy-log")].status == "SOURCE_ONLY"
    assert found[("nat", "nat", "tags", "tag-a")].status == "RESOLVED"
    assert found[("nat", "nat", "to_interface", "ethernet1/1")].status == "RESOLVED"
    assert found[("nat", "nat", "source_translation.interface", "ethernet1/1")].status == "RESOLVED"
    assert found[("zone", "inside", "members", "ethernet1/1")].status == "RESOLVED"
    assert found[("zone", "inside", "log_setting", "zone-log")].status == "SOURCE_ONLY"


from pathlib import Path

from fwmigrate.vendors.palo_alto.source_builder import build_panos_config


FIXTURES = Path(__file__).parents[2] / "fixtures" / "palo_alto"


def test_relationship_views_preserve_source_and_extract_firewall_topology():
    config = build_panos_config((FIXTURES / "integrated_firewall.xml").read_text())
    before = config.model_dump(mode="json")
    derived = build_semantic_test_view(config)

    assert config.model_dump(mode="json") == before
    assert {zone.name for zone in config.network.zones} == {"trust", "untrust"}
    assert any(item.status == "RESOLVED" and item.reference_name == "strict-profiles" for item in derived.reference_resolutions)
    ethernet = next(item for item in derived.interface_topology if item.interface == "ethernet1/1")
    assert ethernet.imported_vsys == ("vsys1",)
    assert ethernet.zones == ("trust",)
    assert ethernet.virtual_routers == ("vr-main",)
    assert derived.nat[0].source_translation_mode == "dynamic-ip-and-port"


def test_panorama_shadowing_and_effective_order_are_explicitly_ambiguous():
    config = build_panos_config((FIXTURES / "integrated_panorama.xml").read_text())
    derived = build_semantic_test_view(config)

    assert any(item.family == "address" and item.name == "shadowed" for item in derived.shadowing)
    assert any(item.status == "AMBIGUOUS" and item.reference_name == "shadowed" for item in derived.reference_resolutions)
    child_order = [item for item in derived.policy_order if item.target_scope.endswith(":child:device:panorama")]
    assert [item.rule_name for item in child_order[:6]] == [
        "shared-pre", "parent-pre", "child-pre",
        "child-post", "parent-post", "shared-post",
    ]


def test_derived_views_are_non_mutating_for_required_fixtures():
    for name in ("integrated_panorama.xml", "integrated_firewall.xml", "phase94_production.xml"):
        config = build_panos_config((FIXTURES / name).read_text())
        before = config.model_dump(mode="json")
        build_semantic_test_view(config)
        assert config.model_dump(mode="json") == before


def test_literals_predefined_services_tags_and_interface_units_are_classified_from_source():
    config = build_panos_config("""<config><devices><entry name='fw'><network><interface><tunnel><units><entry name='tunnel.1'/></units></tunnel></interface></network>
      <vsys><entry name='vsys1'><tag><entry name='production'><color>color1</color><comments>keep</comments></entry></tag>
      <import><network><interface><member>tunnel.1</member></interface></network></import>
      <rulebase><security><rules><entry name='allow'><from><member>any</member></from><to><member>any</member></to>
      <source><member>72.5.65.111/32</member><member>::1</member><member>panw-highrisk-ip-list</member><member>panw-known-ip-list</member><member>MY</member><member>unknown-address</member></source><destination><member>any</member></destination>
      <service><member>service-http</member><member>service-https</member><member>unknown-service</member></service>
      <application><member>any</member></application><tag><member>production</member></tag><action>allow</action></entry></rules></security></rulebase>
      </entry></vsys></entry></devices></config>""")

    derived = build_semantic_test_view(config)
    status = {(item.owner_field, item.reference_name): item.status for item in derived.reference_resolutions}

    assert config.objects.tags[0].name == "production"
    assert config.objects.tags[0].comments == "keep"
    assert status[("tags", "production")] == "RESOLVED"
    assert status[("source", "72.5.65.111/32")] == "SOURCE_ONLY"
    assert status[("source", "::1")] == "SOURCE_ONLY"
    assert status[("source", "panw-highrisk-ip-list")] == "SOURCE_ONLY"
    assert status[("source", "panw-known-ip-list")] == "SOURCE_ONLY"
    assert status[("source", "MY")] == "SOURCE_ONLY"
    assert status[("source", "unknown-address")] == "UNRESOLVED"
    assert status[("service", "service-http")] == "SOURCE_ONLY"
    assert status[("service", "service-https")] == "SOURCE_ONLY"
    assert status[("service", "unknown-service")] == "UNRESOLVED"
    tunnel = next(item for item in derived.interface_topology if item.interface == "tunnel.1")
    assert tunnel.imported_vsys == ("vsys1",)
    assert "import of missing interface" not in tunnel.issues


def test_vsys_interface_imports_use_device_ownership_and_report_real_missing_imports():
    config = build_panos_config("""<config><devices><entry name='fw'><network><interface><ethernet>
      <entry name='ethernet1/1'/><entry name='ethernet1/2'/></ethernet><tunnel><units><entry name='tunnel.1'/></units></tunnel>
      </interface></network><vsys><entry name='vsys1'><import><network><interface>
      <member>ethernet1/1</member><member>tunnel.1</member><member>ethernet1/99</member>
      </interface></network></import></entry></vsys></entry></devices></config>""")
    before = config.model_dump(mode="json")
    derived = build_semantic_test_view(config)

    assert config.model_dump(mode="json") == before
    assert not any(item.message == "imported interface was not found in device network configuration" and item.source_name != "ethernet1/99" for item in derived.relationship_issues)
    missing = [item for item in derived.relationship_issues if item.source_name == "ethernet1/99"]
    assert len(missing) == 1
    assert missing[0].field == "interfaces"
    validation = validate_panos_config(config, derived.relationships, derived.transformations)
    warnings = [item for item in validation.warnings if item.source_name == "ethernet1/99"]
    assert len(warnings) == 1
    assert warnings[0].scope_identity.endswith(":device:fw")


def test_interface_topology_does_not_cross_managed_device_boundaries():
    config = build_panos_config("""<config><devices>
      <entry name='fw-a'><network><interface><ethernet><entry name='ethernet1/1'/></ethernet></interface></network>
        <vsys><entry name='vsys1'><import><network><interface><member>ethernet1/1</member></interface></network></import>
          <zone><entry name='zone-a'><network><layer3><member>ethernet1/1</member></layer3></network></entry></zone>
        </entry></vsys></entry>
      <entry name='fw-b'><network><interface><ethernet><entry name='ethernet1/1'/></ethernet></interface></network>
        <vsys><entry name='vsys1'><import><network><interface><member>ethernet1/1</member></interface></network></import>
          <zone><entry name='zone-b'><network><layer3><member>ethernet1/1</member></layer3></network></entry></zone>
        </entry></vsys></entry>
    </devices></config>""")
    derived = build_semantic_test_view(config)

    fw_a = next(item for item in derived.interface_topology if item.scope == "device:fw-a:device:fw-a")
    fw_b = next(item for item in derived.interface_topology if item.scope == "device:fw-b:device:fw-b")

    assert fw_a.imported_vsys == ("vsys1",)
    assert fw_b.imported_vsys == ("vsys1",)
    assert fw_a.zones == ("zone-a",)
    assert fw_b.zones == ("zone-b",)


def test_zone_membership_without_same_device_vsys_import_is_reported():
    config = build_panos_config("""<config><devices><entry name='fw'>
      <network><interface><ethernet><entry name='ethernet1/1'/></ethernet></interface></network>
      <vsys><entry name='vsys1'><zone><entry name='trust'>
        <network><layer3><member>ethernet1/1</member></layer3></network>
      </entry></zone></entry></vsys>
    </entry></devices></config>""")
    derived = build_semantic_test_view(config)

    interface = next(item for item in derived.interface_topology if item.interface == "ethernet1/1")
    assert interface.zones == ()
    assert "zone member is not imported into this VSYS" in interface.issues


def test_panorama_policy_order_uses_hierarchy_not_device_group_xml_position():
    config = build_panos_config("""<config><shared>
      <pre-rulebase><security><rules><entry name='shared-pre'/></rules></security></pre-rulebase>
      <post-rulebase><security><rules><entry name='shared-post'/></rules></security></post-rulebase>
    </shared><devices><entry name='panorama'><device-group>
        <entry name='child'><parent-dg>parent</parent-dg>
          <pre-rulebase><security><rules><entry name='child-pre'/></rules></security></pre-rulebase>
          <post-rulebase><security><rules><entry name='child-post'/></rules></security></post-rulebase>
        </entry>
        <entry name='parent'>
          <pre-rulebase><security><rules><entry name='parent-pre'/></rules></security></pre-rulebase>
          <post-rulebase><security><rules><entry name='parent-post'/></rules></security></post-rulebase>
        </entry>
      </device-group></entry></devices>
    </config>""")
    derived = build_semantic_test_view(config)

    child = [
        item.rule_name for item in derived.policy_order
        if item.target_scope.startswith("device-group:child")
    ]
    assert child[:6] == [
        "shared-pre", "parent-pre", "child-pre",
        "child-post", "parent-post", "shared-post",
    ]


from pathlib import Path

from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity


def test_shared_device_group_and_nested_scopes_remain_explicit():
    path = Path(__file__).parents[2] / "fixtures" / "palo_alto" / "integrated_panorama.xml"
    records = {item.name: item for item in build_panos_config(path.read_text()).source_inventory}
    assert records["shared-net"].scope.kind == "shared"
    assert records["parent-pre"].scope.device_group == "parent"
    assert records["child-pre"].scope.parent_device_group == "parent"


def test_template_and_template_stack_owners_remain_distinct():
    path = Path(__file__).parents[2] / "fixtures" / "palo_alto" / "template_scope.xml"
    config = build_panos_config(path.read_text())
    interfaces = config.network.interfaces
    assert len(interfaces) == 3
    assert {(item.scope.kind, item.scope.name) for item in interfaces} == {
        ("template", "template-a"), ("template", "template-b"), ("template-stack", "stack-a")
    }
    assert len({pan_scope_identity(item.scope) for item in interfaces}) == 3
    assert {record.scope.kind for record in config.source_inventory if record.source_path.endswith("ethernet/entry")} == {"template", "template-stack"}
    topology = build_semantic_test_view(config).interface_topology
    assert len([item for item in topology if item.interface == "ethernet1/1"]) == 3


def test_same_named_vsys_on_different_devices_have_distinct_scope_identity():
    config = build_panos_config("""<config><devices>
      <entry name='fw-a' serial='serial-a'><vsys><entry name='vsys1'><address><entry name='same'><ip-netmask>192.0.2.1</ip-netmask></entry></address><rulebase><security><rules><entry name='rule-a'><source><member>same</member></source></entry></rules></security></rulebase></entry></vsys></entry>
      <entry name='fw-b' serial='serial-b'><vsys><entry name='vsys1'><address><entry name='same'><ip-netmask>192.0.2.2</ip-netmask></entry></address><rulebase><security><rules><entry name='rule-b'><source><member>same</member></source></entry></rules></security></rulebase></entry></vsys></entry>
    </devices></config>""")
    addresses = config.objects.addresses
    assert len(addresses) == 2
    assert addresses[0].scope.vsys == addresses[1].scope.vsys == "vsys1"
    assert {item.scope.device_serial for item in addresses} == {"serial-a", "serial-b"}
    assert pan_scope_identity(addresses[0].scope) != pan_scope_identity(addresses[1].scope)
    resolutions = {item.owner_name: item for item in build_semantic_test_view(config).reference_resolutions if item.owner_family == "policy" and item.owner_field == "source"}
    assert resolutions["rule-a"].status == resolutions["rule-b"].status == "RESOLVED"
    assert resolutions["rule-a"].resolved_target_scope.device_serial == "serial-a"
    assert resolutions["rule-b"].resolved_target_scope.device_serial == "serial-b"


def test_template_vsys_scope_identity_includes_vsys():
    config = build_panos_config("""<config><devices><entry name='panorama'><template><entry name='template-a'><config><devices>
      <entry name='fw-a' serial='SER-A'><vsys>
        <entry name='vsys1'><address><entry name='same'><ip-netmask>192.0.2.1</ip-netmask></entry></address></entry>
        <entry name='vsys2'><address><entry name='same'><ip-netmask>192.0.2.2</ip-netmask></entry></address></entry>
      </vsys></entry>
    </devices></config></entry></template></entry></devices></config>""")
    addresses = config.objects.addresses
    assert len(addresses) == 2
    assert {item.scope.vsys for item in addresses} == {"vsys1", "vsys2"}
    assert len({pan_scope_identity(item.scope) for item in addresses}) == 2
    scoped = [scope for scope in config.scopes if scope.kind == "template" and scope.vsys]
    assert {scope.vsys for scope in scoped} == {"vsys1", "vsys2"}


def test_managed_vsys_resolves_device_group_ancestor_and_shared_objects():
    config = build_panos_config("""<config>
      <shared><address><entry name='shared-a'><ip-netmask>10.0.0.1/32</ip-netmask></entry></address></shared>
      <devices><entry name='panorama'><device-group>
        <entry name='parent'>
          <address><entry name='parent-a'><ip-netmask>10.0.0.2/32</ip-netmask></entry></address>
        </entry>
        <entry name='child'>
          <parent-dg>parent</parent-dg>
          <address><entry name='child-a'><ip-netmask>10.0.0.3/32</ip-netmask></entry></address>
          <devices><entry name='SER-A'><vsys><entry name='vsys1'>
            <rulebase><security><rules><entry name='local-rule'>
              <source>
                <member>child-a</member>
                <member>parent-a</member>
                <member>shared-a</member>
              </source>
            </entry></rules></security></rulebase>
          </entry></vsys></entry></devices>
        </entry>
      </device-group></entry></devices>
    </config>""")

    resolutions = {
        item.reference_name: item
        for item in build_semantic_test_view(config).reference_resolutions
        if item.owner_name == "local-rule" and item.owner_field == "source"
    }

    assert set(resolutions) == {"child-a", "parent-a", "shared-a"}
    assert all(item.status == "RESOLVED" for item in resolutions.values())
    assert resolutions["child-a"].resolved_target_scope.device_group == "child"
    assert resolutions["parent-a"].resolved_target_scope.device_group == "parent"
    assert resolutions["shared-a"].resolved_target_scope.kind == "shared"
