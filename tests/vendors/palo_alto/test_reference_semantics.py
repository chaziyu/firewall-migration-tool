
from fwmigrate.vendors.palo_alto.model.address import PANAddress, PANAddressGroup
from fwmigrate.vendors.palo_alto.model.globalprotect import PANGlobalProtectGateway, PANGlobalProtectGatewayClientAuth
from fwmigrate.vendors.palo_alto.model.extended_sections import PANAuthenticationProfile, PANAuthenticationSequence
from fwmigrate.vendors.palo_alto.model.interface import PANInterface, PANInterfaceUnit
from fwmigrate.vendors.palo_alto.model.identity import PANLocalUser, PANLocalUserGroup
from fwmigrate.vendors.palo_alto.model.nat import PANDestinationTranslation, PANDynamicDestinationTranslation, PANDynamicIPAndPortTranslation, PANNATRule
from fwmigrate.vendors.palo_alto.model.sdwan import PANSDWANInterfaceProfile, PANSDWANRule
from fwmigrate.vendors.palo_alto.model.service import PANService
from fwmigrate.vendors.palo_alto.model.source import PANOSConfig
from fwmigrate.vendors.palo_alto.model.tag import PANTag
from fwmigrate.vendors.palo_alto.model.zone import PANZone
from fwmigrate.vendors.palo_alto.relationships.references import resolve_references
from fwmigrate.vendors.palo_alto.source_model import PANScope
from fwmigrate.vendors.palo_alto.source_model import PANSourceRecord
from fwmigrate.vendors.palo_alto.model.security_profile import PANSecurityProfileGroup
from fwmigrate.vendors.palo_alto.validation.validator import validate_panos_config
from fwmigrate.vendors.palo_alto.native import build_derived_views
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter


def test_reference_resolution_reports_missing_references_without_repairing_source():
    result = PaloAltoSourceReporter().analyze_source("""<config><shared><rulebase><security><rules>
      <entry name='missing-reference'><source><member>missing-x</member></source></entry>
    </rules></security></rulebase></shared></config>""")
    rule = result.config.security_rules[0]
    relationship = next(item for item in result.derived.reference_resolutions if item.reference_name == "missing-x")
    assert rule.source == ["missing-x"]
    assert relationship.status == "UNRESOLVED"
    assert any(item.severity == "error" and "missing-x" in item.message for item in result.validation.issues)
    assert result.config.addresses == []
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
    references = {item.reference_name: item for item in analysis.derived.reference_resolutions}
    for name in ('panw-highrisk-ip-list', 'panw-known-ip-list', 'panw-bulletproof-ip-list', 'panw-torexit-ip-list', 'default', 'strict'):
        assert references[name].status == "SOURCE_ONLY"
        assert "predefined" in references[name].resolution_reason
    assert references['panw-typo-ip-list'].status == 'UNRESOLVED'
    assert references['missing-custom-profile'].status == 'UNRESOLVED'
    assert len(analysis.validation.errors) == 2
    assert analysis.config.vulnerability_profiles == []
    assert analysis.config.addresses == []
    explicit = source.replace('<shared>', '<shared><address><entry name="panw-bulletproof-ip-list"><ip-netmask>192.0.2.0/24</ip-netmask></entry></address><profiles><vulnerability><entry name="default"/></vulnerability></profiles>')
    analysis = PaloAltoSourceReporter().analyze_source(explicit)
    references = {item.reference_name: item for item in analysis.derived.reference_resolutions}
    assert references['panw-bulletproof-ip-list'].status == 'RESOLVED'
    assert references['default'].status == 'RESOLVED'
    ambiguous = explicit.replace('<address>', '<address><entry name="panw-bulletproof-ip-list"><ip-netmask>198.51.100.0/24</ip-netmask></entry>', 1)
    analysis = PaloAltoSourceReporter().analyze_source(ambiguous)
    assert next(item for item in analysis.derived.reference_resolutions if item.reference_name == 'panw-bulletproof-ip-list').status == 'AMBIGUOUS'


def test_source_only_target_is_reviewed_but_missing_target_is_error():
    shared = PANScope(kind="shared", name="shared")
    config = PANOSConfig(scopes=[shared], security_profile_groups=[PANSecurityProfileGroup(name="group", scope=shared, vulnerability=["visible", "missing"])],
                        source_inventory=[PANSourceRecord(kind="vulnerability", source_path="config/shared/profiles/vulnerability/entry", name="visible", scope=shared)])
    resolutions, _ = resolve_references(config)
    assert [(item.reference_name, item.status) for item in resolutions] == [("visible", "SOURCE_ONLY"), ("missing", "UNRESOLVED")]
    assert resolutions[0].resolution_reason.startswith("EXTRACTION_INCOMPLETE")
    derived = build_derived_views(config)
    issues = validate_panos_config(config, derived).issues
    assert any(item.severity == "warning" and "visible" in item.message for item in issues)
    assert any(item.severity == "error" and "missing" in item.message for item in issues)


def test_sdwan_local_user_and_globalprotect_reference_semantics():
    shared = PANScope(kind="shared", name="shared")
    rule_scope = PANScope(kind="device-group", name="child", parent_device_group="parent")
    parent = PANScope(kind="device-group", name="parent")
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
    resolutions, _ = resolve_references(PANOSConfig(
        scopes=[shared, parent, rule_scope],
        zones=[PANZone(name="shared-zone", source_path="zone", scope=shared)],
        addresses=[PANAddress(name="shared-address", source_path="address", scope=shared), PANAddress(name="ambiguous", source_path="address", scope=shared)],
        address_groups=[PANAddressGroup(name="ambiguous", source_path="address-group", scope=shared)],
        services=[PANService(name="shared-service", source_path="service", scope=shared)],
        tags=[PANTag(name="shared-tag", scope=shared)],
        sdwan_rules=[rule],
        local_users=[PANLocalUser(name="local-user", scope=parent)],
        local_user_groups=[PANLocalUserGroup(name="local-group", scope=rule_scope, members=["local-user", "external-group"])],
        globalprotect_gateways=[PANGlobalProtectGateway(name="gateway", scope=rule_scope, certificate_profile="cert", ssl_tls_service_profile="tls", client_authentication=[PANGlobalProtectGatewayClientAuth(authentication_profile="auth")])],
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
    scope = PANScope(kind="shared", name="shared")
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
    resolutions, _ = resolve_references(PANOSConfig(
        scopes=[scope], addresses=[source, destination, address], tags=[], nat_rules=[nat],
        interfaces=[interface], interface_units=[unit], sdwan_interface_profiles=[profile], zones=[zone],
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
        for item in result.derived.reference_resolutions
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
    shared = PANScope(kind="shared", name="shared")
    device = PANScope(kind="device", name="fw")
    other_device = PANScope(kind="device", name="other-fw")
    gateways = [
        PANGlobalProtectGateway(name="profile-ref", scope=device, client_authentication=[PANGlobalProtectGatewayClientAuth(authentication_profile="profile")]),
        PANGlobalProtectGateway(name="sequence-ref", scope=device, client_authentication=[PANGlobalProtectGatewayClientAuth(authentication_profile="sequence")]),
        PANGlobalProtectGateway(name="missing-ref", scope=device, client_authentication=[PANGlobalProtectGatewayClientAuth(authentication_profile="missing")]),
        PANGlobalProtectGateway(name="collision-ref", scope=device, client_authentication=[PANGlobalProtectGatewayClientAuth(authentication_profile="collision")]),
        PANGlobalProtectGateway(name="scope-ref", scope=device, client_authentication=[PANGlobalProtectGatewayClientAuth(authentication_profile="hidden")]),
    ]
    config = PANOSConfig(
        scopes=[shared, device, other_device], globalprotect_gateways=gateways,
        authentication_profiles=[
            PANAuthenticationProfile(name="profile", scope=shared),
            PANAuthenticationProfile(name="collision", scope=shared),
            PANAuthenticationProfile(name="hidden", scope=other_device),
        ],
        authentication_sequences=[
            PANAuthenticationSequence(name="sequence", scope=shared),
            PANAuthenticationSequence(name="collision", scope=shared),
        ],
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
        for item in result.derived.reference_resolutions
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
