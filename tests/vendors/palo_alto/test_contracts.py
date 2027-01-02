from io import BytesIO

from openpyxl import load_workbook

from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter


def _analyze(xml: str):
    return PaloAltoSourceReporter().analyze_source(xml)


def _sheet(analysis, name: str):
    output = BytesIO()
    PaloAltoSourceReporter().export_excel(analysis, output)
    return load_workbook(BytesIO(output.getvalue()), data_only=True)[name]


def test_nat_translation_branches_keep_source_type_and_report_values():
    analysis = _analyze("""<config><shared><rulebase><nat><rules>
      <entry name='dynamic'><nat-type>nat64</nat-type><to-interface>ethernet1/1</to-interface><source-translation><dynamic-ip><translated-address><member>pool-a</member></translated-address><fallback><interface-address><interface>ethernet1/2</interface></interface-address></fallback></dynamic-ip></source-translation></entry>
      <entry name='persistent'><source-translation><persistent-dynamic-ip-and-port><translated-address><member>pool-b</member></translated-address></persistent-dynamic-ip-and-port></source-translation></entry>
      <entry name='static'><source-translation><static-ip><translated-address>203.0.113.7</translated-address></static-ip></source-translation></entry>
    </rules></nat></rulebase></shared></config>""")
    dynamic, persistent, static = analysis.config.nat.rules
    assert (dynamic.nat_type, dynamic.to_interface) == ("nat64", "ethernet1/1")
    assert (dynamic.source_translation.translation_type, persistent.source_translation.translation_type, static.source_translation.translation_type) == ("dynamic-ip", "persistent-dynamic-ip-and-port", "static-ip")
    assert dynamic.source_translation.fallback["interface-address"]["interface"] == "ethernet1/2"
    assert not any(issue.message == "NAT rule has no explicit translation branch" for issue in analysis.validation.issues)
    sheet = _sheet(analysis, "NAT Rules")
    headers = {cell.value: cell.column for cell in sheet[3]}
    assert sheet.cell(4, headers["Source Translation Type"]).value == "dynamic-ip"
    assert sheet.cell(5, headers["Derived Source Translation Mode"]).value == "persistent-dynamic-ip-and-port"


def test_logical_router_posture_uses_explicit_bgp_enable():
    from fwmigrate.vendors.palo_alto.security_audit import evaluate_paloalto_posture

    for bgp, enabled in (("", False), ("<bgp><enable>no</enable></bgp>", False),
                         ("<bgp><enable>yes</enable></bgp>", True)):
        analysis = _analyze(f"""<config><devices><entry name="fw"><network>
          <logical-router><entry name="lr"><vrf><entry name="v1">
            <routing-protocol>{bgp}</routing-protocol>
          </entry></vrf></entry></logical-router>
        </network></entry></devices></config>""")
        posture = evaluate_paloalto_posture(analysis.config, analysis.relationships)
        assert ("BGP enabled" in posture["internet_sub"]) is enabled


def test_virtual_and_logical_routes_reach_validation_and_excel():
    analysis = _analyze("""<config><devices><entry name='fw'><network>
      <virtual-router><entry name='vr1'><routing-table><ip><static-route><entry name='r1'><destination>10.0.0.0/8</destination><nexthop><next-vr>vr2</next-vr></nexthop><admin-dist>10</admin-dist><bfd><profile>b1</profile></bfd><path-monitor><enable>yes</enable><monitor-destinations><entry name='target'><destination>192.0.2.1</destination></entry></monitor-destinations></path-monitor></entry></static-route></ip></routing-table></entry></virtual-router>
      <logical-router><entry name='lr1'><vrf><entry name='v1'><routing-table><ip><static-route><entry name='r2'><destination>bad-route</destination><nexthop><next-lr>lr2</next-lr></nexthop></entry></static-route></ip></routing-table></entry></vrf></entry></logical-router>
    </network></entry></devices></config>""")
    vr_route, lr_route = build_semantic_test_view(analysis.config).static_routes
    assert (vr_route.nexthop_type, vr_route.nexthop, vr_route.admin_distance, vr_route.bfd_profile) == ("next-vr", "vr2", "10", "b1")
    assert vr_route.path_monitor.targets[0].destination == "192.0.2.1"
    assert (lr_route.nexthop_type, lr_route.nexthop) == ("next-lr", "lr2")
    assert any(issue.domain == "route" and "bad-route" in issue.message for issue in analysis.validation.issues)
    sheet = _sheet(analysis, "Static Routes - LR")
    headers = {cell.value: cell.column for cell in sheet[3]}
    assert sheet.cell(4, headers["Route Name"]).value == "r2"
    assert sheet.cell(4, headers["Next Hop Type"]).value == "next-lr"


def test_nested_ike_and_sdwan_hierarchies_are_typed_without_secret_values():
    secret = "dont-export-this-psk"
    analysis = _analyze(f"""<config><shared>
      <sdwan-interface-profile><entry name='link'><link-tag>WAN</link-tag></entry></sdwan-interface-profile>
      <profiles><sdwan-path-quality><entry name='quality'><metric><latency><threshold>30</threshold></latency><pkt-loss><sensitivity>high</sensitivity></pkt-loss></metric></entry></sdwan-path-quality></profiles>
      <rulebase><sdwan><rules><entry name='steer'><action><traffic-distribution-profile>dist</traffic-distribution-profile></action></entry></rules></sdwan></rulebase>
      <network><ike><gateway><entry name='gw'><protocol><version>ikev2</version><ikev2><ike-crypto-profile>crypto</ike-crypto-profile></ikev2></protocol><authentication><pre-shared-key><key>{secret}</key></pre-shared-key></authentication></entry></gateway></ike></network>
    </shared></config>""")
    config = analysis.config
    assert config.network.sdwan_interface_profiles[0].link_tag == "WAN"
    assert (config.network.sdwan_path_quality_profiles[0].latency_threshold, config.network.sdwan_path_quality_profiles[0].packet_loss_sensitivity) == ("30", "high")
    assert config.network.sdwan_rules[0].traffic_distribution_profile == "dist"
    gateway = config.vpn.ike_gateways[0]
    assert (gateway.ike_version, gateway.ikev2_crypto_profile, gateway.pre_shared_key_configured) == ("ikev2", "crypto", True)
    assert secret not in str(config.model_dump())
    assert secret not in str(_sheet(analysis, "IKE Gateways").values)


def test_inventory_and_workbook_show_source_only_records_without_invalid_sheet_names():
    analysis = _analyze("<config><shared><unknown-section><entry name='unsupported'><foo>bar</foo></entry></unknown-section></shared></config>")
    unsupported = _sheet(analysis, "Unsupported Source")
    headers = {cell.value: cell.column for cell in unsupported[3]}
    assert unsupported.cell(4, headers["Status"]).value == "SOURCE_ONLY"
    output = BytesIO()
    PaloAltoSourceReporter().export_excel(analysis, output)
    workbook = load_workbook(BytesIO(output.getvalue()), data_only=True)
    assert all(len(name) <= 31 for name in workbook.sheetnames)
    assert "SD-WAN Distribution Links" not in workbook.sheetnames


from hashlib import sha256
from pathlib import Path

from tests.support.palo_alto_semantics import build_semantic_test_view
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config
from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity
from fwmigrate.vendors.palo_alto.validation import validate_panos_config


FIXTURE = Path(__file__).parents[2] / "fixtures" / "palo_alto" / "all_targets_explicit.xml"


def test_all_target_fixture_has_explicit_native_policy_and_topology_evidence():
    source = FIXTURE.read_text(encoding="utf-8")
    analysis = PaloAltoSourceReporter().analyze_source(source)
    config = analysis.config

    assert config.source_version == "11.1.0"
    assert {item.name for item in config.network.interfaces} >= {"ethernet1/1", "ethernet1/2"}
    assert {item.name for item in config.network.zones} >= {"inside", "outside"}
    assert {item.name for item in config.objects.addresses} >= {"inside-net", "app-server"}
    assert any(item.name == "inside-hosts" for item in config.objects.address_groups)
    assert {item.name for item in config.objects.services} >= {"tcp-range", "udp-range"}
    assert any(item.name == "approved-services" for item in config.objects.service_groups)

    policies = {item.name: item for item in config.firewall.security_rules}
    assert list(policies).index("deny-app-before-allow") < list(policies).index("allow-inside-services")
    assert policies["deny-app-before-allow"].application == ["custom-business-app"]
    assert policies["deny-app-before-allow"].action == "deny"
    assert policies["disabled-predecessor"].disabled == "yes"
    assert policies["allow-inside-services"].service == ["approved-services"]
    unrestricted = policies["unrestricted-l3-l4"]
    assert unrestricted.from_zones == ["any"] and unrestricted.to_zones == ["any"]
    assert unrestricted.action == "allow" and unrestricted.disabled == "no"

    route = next(route for router in config.routing.virtual_routers for route in router.static_routes or ())
    assert route.destination == "0.0.0.0/0"
    assert route.nexthop_ip_address == "198.51.100.254"
    assert route.nexthop_ip_address != "198.51.100.1"
    nat = next(item for item in config.nat.rules if item.name == "disabled-unsupported-nat")
    assert nat.disabled == "yes"
    assert "future-translation-mode" in nat.raw_extra

    assert not any(item.disabled != "yes" for item in config.nat.rules)
    assert analysis.validation is not None
    assert analysis.relationships is not None and analysis.transformations is not None


def test_source_contract_preserves_scope_order_missing_values_unknown_xml_and_redacts_secrets():
    source = """<config version='11.1.0'><shared>
      <address><entry name='same'><ip-netmask>192.0.2.1</ip-netmask></entry></address>
      <future-settings><api-key>never-export-this</api-key><mode>custom</mode></future-settings>
    </shared><devices>
      <entry name='fw-a'><vsys><entry name='vsys1'><address><entry name='same'><ip-netmask>198.51.100.1</ip-netmask></entry><entry name='malformed-address'><ip-range>10.0.0.9-10.0.0.1</ip-range></entry></address>
        <pre-rulebase><security><rules><entry name='before'><action>deny</action></entry></rules></security></pre-rulebase>
        <rulebase><security><rules><entry name='omitted-fields'/><entry name='malformed'><action>maybe</action></entry></rules></security></rulebase>
        <post-rulebase><security><rules><entry name='after'><action>allow</action></entry></rules></security></post-rulebase>
      </entry></vsys></entry>
      <entry name='fw-b'><vsys><entry name='vsys1'><address><entry name='same'><ip-netmask>203.0.113.1</ip-netmask></entry></address></entry></vsys></entry>
    </devices></config>"""
    config = build_panos_config(source)
    identities = {pan_scope_identity(scope) for scope in config.scopes if scope.kind == "vsys"}
    assert len(identities) == 2
    assert len({pan_scope_identity(item.scope) for item in config.objects.addresses}) == 3
    assert {item.name: item.rulebase_position for item in config.firewall.security_rules} == {
        "before": "pre", "omitted-fields": "local", "malformed": "local", "after": "post"
    }
    assert config.firewall.security_rules[1].action is None
    assert config.firewall.security_rules[2].action == "maybe"
    assert "never-export-this" not in repr(config.model_dump())
    assert any("[REDACTED]" in item.raw_xml for item in config.source_inventory)
    assert any("future-settings" in item.source_path for item in config.source_inventory)

    derived = build_semantic_test_view(config)
    validation = validate_panos_config(config, derived.relationships, derived.transformations)
    assert any(issue.domain == "address" for issue in validation.errors)


def test_active_nat_variants_are_distinct_source_evidence():
    source = """<config><devices><entry name='fw'><vsys><entry name='vsys1'><rulebase><nat><rules>
      <entry name='active-snat'><source-translation><dynamic-ip-and-port><interface-address><interface>ethernet1/2</interface></interface-address></dynamic-ip-and-port></source-translation></entry>
      <entry name='active-dnat'><destination-translation><translated-address>10.0.0.20</translated-address><translated-port>8443</translated-port></destination-translation></entry>
    </rules></nat></rulebase></entry></vsys></entry></devices></config>"""
    config = build_panos_config(source)
    nat = {item.name: item for item in config.nat.rules}
    assert nat["active-snat"].disabled is None
    assert nat["active-snat"].source_translation is not None
    assert nat["active-dnat"].disabled is None
    assert nat["active-dnat"].destination_translation is not None


def test_analysis_does_not_mutate_source_model_and_preview_and_excel_work():
    source = FIXTURE.read_text(encoding="utf-8")
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source(source)
    before = analysis.config.model_dump(mode="json")
    digest = sha256(repr(before).encode("utf-8")).hexdigest()

    preview = reporter.build_preview(analysis)
    output = BytesIO()
    reporter.export_excel(analysis, output)

    assert preview
    assert output.getvalue().startswith(b"PK")
    assert analysis.config.model_dump(mode="json") == before
    assert sha256(repr(analysis.config.model_dump(mode="json")).encode("utf-8")).hexdigest() == digest
