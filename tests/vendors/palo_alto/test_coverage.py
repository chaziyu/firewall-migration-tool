from pathlib import Path
from io import BytesIO

from openpyxl import load_workbook

from fwmigrate.vendors.palo_alto.export.excel import export_panos_excel
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config
from fwmigrate.vendors.palo_alto.source_accounting import build_source_accounting
from fwmigrate.vendors.palo_alto.pipeline import build_derived_views
from fwmigrate.vendors.palo_alto.web_report import build_panos_preview


FIXTURES = Path(__file__).parents[2] / "fixtures" / "palo_alto"


def _evidence(config, marker: str) -> bool:
    return marker in str(config.model_dump())


def test_rich_fixtures_keep_unsupported_source_evidence():
    cases = {
        "policy_families.xml": ("future-policy",),
        "interfaces_extended.xml": ("future-l3", "future-l2"),
        "dynamic_routing.xml": ("future-peer-field", "future-bgp-field"),
        "phase94_production.xml": (),
    }

    for filename, markers in cases.items():
        config = build_panos_config((FIXTURES / filename).read_text())
        assert config.source_inventory
        assert config.source_accounting is not None
        for marker in markers:
            assert _evidence(config, marker), f"missing source evidence {marker} in {filename}"


def test_typed_extraction_does_not_drop_inventory_entries():
    for filename in ("policy_families.xml", "interfaces_extended.xml", "dynamic_routing.xml", "phase94_production.xml"):
        config = build_panos_config((FIXTURES / filename).read_text())
        assert config.source_inventory
        assert all(record.raw_xml for record in config.source_inventory)


def test_accounting_excludes_containers_and_references_and_matches_preview_and_full_excel():
    source = """<config><shared><service/><service-group/></shared>
      <devices><entry name='fw'><deviceconfig><system><route><service>
        <entry name='mgmt-route'/></service></route></system></deviceconfig>
        <vsys><entry name='vsys1'><service><entry name='actual'><protocol><tcp><port>443</port></tcp></protocol></entry></service>
          <rulebase><security><rules><entry name='uuid-rule' uuid='rule-uuid'><action>allow</action></entry>
            <entry name='unknown-rule'><action>allow</action><future-setting>keep</future-setting></entry></rules></security>
          <nat><rules><entry name='uuid-nat' uuid='nat-uuid'/></rules></nat></rulebase>
        </entry></vsys><network><tunnel><ipsec><entry name='tunnel'><auto-key><ike-gateway><entry name='ike-reference'/></ike-gateway></auto-key></entry></ipsec></tunnel></network>
      </entry></devices></config>"""
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source(source)
    accounting = analysis.accounting
    assert analysis.config.source_accounting is accounting
    coverage = {item.domain: item for item in accounting.coverage}

    assert (coverage["service"].source_records, coverage["service"].typed_objects) == (1, 1)
    assert coverage["service_group"].source_records == coverage["service_group"].typed_objects == 0
    assert coverage["ike_gateway"].source_records == coverage["ike_gateway"].typed_objects == 0
    assert coverage["management_service_route"].source_records == 1
    assert coverage["ipsec_ike_gateway_reference"].source_records == 1
    by_name = {item.name: item for item in analysis.config.firewall.security_rules + analysis.config.nat.rules}
    assert accounting.inventory_status(next(item for item in analysis.config.source_inventory if item.name == "uuid-rule")) == "EXTRACTED"
    assert accounting.inventory_status(next(item for item in analysis.config.source_inventory if item.name == "unknown-rule")) == "PARTIAL"
    assert accounting.inventory_status(next(item for item in analysis.config.source_inventory if item.name == "uuid-nat")) == "EXTRACTED"
    assert by_name["uuid-rule"].raw_extra["@attributes"]["uuid"] == "rule-uuid"

    preview = build_panos_preview(analysis)
    preview_coverage = {item["domain"]: item for item in preview["extraction_coverage"]}
    assert (preview_coverage["service"]["source_records"], preview_coverage["service"]["typed_objects"]) == (1, 1)
    assert (preview_coverage["ike_gateway"]["source_records"], preview_coverage["ike_gateway"]["typed_objects"]) == (0, 0)

    output = BytesIO()
    export_panos_excel(analysis, output, profile="full")
    output.seek(0)
    rows = list(load_workbook(output, read_only=True, data_only=True)["Extraction Coverage"].values)
    header_index = next(index for index, row in enumerate(rows) if "Source Domain" in row)
    headers = rows[header_index]
    excel_coverage = {row[headers.index("Source Domain")]: dict(zip(headers, row))
                      for row in rows[header_index + 1:] if row[headers.index("Source Domain")]}
    assert (excel_coverage["service"]["Source Records"], excel_coverage["service"]["Typed Objects"]) == (1, 1)
    assert (excel_coverage["ike_gateway"]["Source Records"], excel_coverage["ike_gateway"]["Typed Objects"]) == (0, 0)


def test_nested_bgp_prefix_and_globalprotect_domains_match_by_owner_and_occurrence():
    source = """<config><devices><entry name='fw'><network><virtual-router>
      <entry name='vr-a'><protocol><bgp><policy><import><rules>
        <entry name='rule-a'><match><address-prefix><entry name='10.0.0.0/8'/><entry name='10.0.0.0/8'/></address-prefix></match></entry>
      </rules></import></policy></bgp></protocol></entry>
      <entry name='vr-b'><protocol><bgp><policy><export><rules>
        <entry name='rule-b'><match><address-prefix><entry name='10.0.0.0/8'/></address-prefix></match></entry>
      </rules></export></policy></bgp></protocol></entry>
    </virtual-router></network><vsys>
      <entry name='vsys1'><global-protect><global-protect-gateway><entry name='gw-a'><remote-user-tunnel-configs><entry name='tunnel-a'><split-tunneling><include-domains><list><entry name='corp.example'/><entry name='corp.example'><future-domain-field>retain</future-domain-field></entry></list></include-domains></split-tunneling></entry></remote-user-tunnel-configs></entry></global-protect-gateway></global-protect></entry>
      <entry name='vsys2'><global-protect><global-protect-gateway><entry name='gw-b'><remote-user-tunnel-configs><entry name='tunnel-b'><split-tunneling><include-domains><list><entry name='corp.example'/></list></include-domains></split-tunneling></entry></remote-user-tunnel-configs></entry></global-protect-gateway></global-protect></entry>
    </vsys></entry></devices></config>"""
    config = build_panos_config(source)
    derived = build_derived_views(config)
    prefix_records = [row for row in config.source_inventory if row.source_path.endswith("/match/address-prefix/entry")]
    domain_records = [row for row in config.source_inventory if row.source_path.endswith("/split-tunneling/include-domains/list/entry")]
    assert [row.name for row in prefix_records] == ["10.0.0.0/8"] * 3
    accounting = build_source_accounting(config)
    assert [accounting.inventory_status(row) for row in prefix_records] == ["EXTRACTED"] * 3
    assert [accounting.inventory_status(row) for row in domain_records] == ["EXTRACTED", "PARTIAL", "EXTRACTED"]
    assert next(item for item in accounting.coverage if item.domain == "bgp_prefix_match").typed_objects == 3
    assert next(item for item in accounting.coverage if item.domain == "globalprotect_split_tunnel_include_domain").typed_objects == 3

    config.routing.virtual_routers[0].bgp.import_rules[0].prefix_matches.pop()
    accounting = build_source_accounting(config)
    assert [accounting.inventory_status(row) for row in prefix_records[:2]] == ["EXTRACTED", "SOURCE_ONLY"]


def test_ha_monitor_router_and_uuid_only_rules_keep_separate_coverage_and_evidence():
    source = """<config><devices><entry name='fw'><deviceconfig><high-availability><group><monitoring>
      <path-monitoring><path-group><virtual-router><entry name='monitor-vr'/></virtual-router></path-group></path-monitoring>
    </monitoring></group></high-availability></deviceconfig><network><virtual-router><entry name='actual-vr'/></virtual-router></network>
    <vsys><entry name='vsys1'><rulebase><pbf><rules>
      <entry name='uuid-pbf' uuid='pbf-uuid'/><entry name='partial-pbf' uuid='pbf-partial'><future-rule>retain</future-rule></entry>
    </rules></pbf><security><default-security-rules><rules>
      <entry name='uuid-default' uuid='default-uuid'/><entry name='partial-default' uuid='default-partial'><future-rule>retain</future-rule></entry>
      <entry name='nested-default' uuid='nested-uuid'><profile-setting><profiles><virus><member>av</member><future-profile>retain</future-profile></virus></profiles></profile-setting></entry>
    </rules></default-security-rules></security></rulebase></entry></vsys>
    </entry></devices></config>"""
    analysis = PaloAltoSourceReporter().analyze_source(source)
    coverage = {item.domain: item for item in analysis.accounting.coverage}
    assert (coverage["virtual_router"].source_records, coverage["virtual_router"].typed_objects) == (1, 1)
    assert (coverage["ha_path_monitor_virtual_router"].source_records,
            coverage["ha_path_monitor_virtual_router"].typed_objects) == (1, 1)

    records = {row.name: row for row in analysis.config.source_inventory}
    assert analysis.accounting.inventory_status(records["uuid-pbf"]) == "EXTRACTED"
    assert analysis.accounting.inventory_status(records["partial-pbf"]) == "PARTIAL"
    assert analysis.accounting.inventory_status(records["uuid-default"]) == "EXTRACTED"
    assert analysis.accounting.inventory_status(records["partial-default"]) == "PARTIAL"
    assert analysis.accounting.inventory_status(records["nested-default"]) == "PARTIAL"
    assert analysis.config.routing.pbf_rules[0].raw_extra["@attributes"]["uuid"] == "pbf-uuid"
    assert analysis.config.firewall.default_security_rules[0].raw_extra["@attributes"]["uuid"] == "default-uuid"


def test_nested_children_match_source_ancestry_by_scope_occurrence_and_keep_unmatched_rows_source_only():
    source = """<config><devices>
      <entry name='fw-a'><deviceconfig><system><permitted-ip><entry name='192.0.2.10'/></permitted-ip></system></deviceconfig>
        <network><interface><ethernet><entry name='ethernet1/1'><layer3><ip><entry name='198.51.100.1/24'/></ip></layer3></entry></ethernet></interface></network>
        <vsys><entry name='vsys1'><log-settings><profiles><entry name='shared'><match-list>
          <entry name='duplicate'><filter>addr.src in 192.0.2.1</filter></entry></match-list></entry></profiles></log-settings></entry></vsys>
      </entry>
      <entry name='fw-b'><deviceconfig><system><permitted-ip><entry name='192.0.2.10'/></permitted-ip></system></deviceconfig>
        <network><interface><ethernet><entry name='ethernet1/1'><layer3><ip><entry name='198.51.100.1/24'/></ip></layer3></entry></ethernet></interface></network>
        <vsys><entry name='vsys2'><log-settings><profiles><entry name='shared'><match-list>
          <entry name='duplicate'><filter>addr.src in 192.0.2.1</filter></entry></match-list></entry></profiles></log-settings></entry></vsys>
      </entry>
    </devices></config>"""
    config = build_panos_config(source)
    derived = build_derived_views(config)
    children = [row for row in config.source_inventory if row.source_path.endswith((
        "deviceconfig/system/permitted-ip/entry", "layer3/ip/entry", "log-settings/profiles/entry/match-list/entry"))]
    accounting = build_source_accounting(config)
    assert len(children) == 6
    assert all(accounting.inventory_status(row) == "EXTRACTED" for row in children)
    assert [item.ipv4_addresses for item in config.network.interfaces] == [["198.51.100.1/24"], ["198.51.100.1/24"]]
    assert [item.match_list[0]["filter"] for item in config.logging.log_forwarding_profiles] == [
        "addr.src in 192.0.2.1", "addr.src in 192.0.2.1"]

    config.network.interfaces[0].ipv4_addresses = []
    config.logging.log_forwarding_profiles[0].match_list = []
    config.system.system_settings[0].permitted_ip = []
    accounting = build_source_accounting(config)
    assert accounting.inventory_status(next(row for row in children if row.source_path.endswith("layer3/ip/entry") and row.source_ancestry[-2][2] == 0)) == "SOURCE_ONLY"
    assert accounting.inventory_status(next(row for row in children if row.source_path.endswith("match-list/entry") and row.source_ancestry[-2][2] == 0)) == "SOURCE_ONLY"
    assert accounting.inventory_status(next(row for row in children if row.source_path.endswith("permitted-ip/entry") and row.source_ancestry[-1][2] == 0)) == "SOURCE_ONLY"


def test_nested_security_profile_rules_and_ipsec_gateway_refs_match_owner_scope_and_occurrence():
    source = """<config><devices>
      <entry name='fw-a'><network><tunnel><ipsec><entry name='vpn'><auto-key><ike-gateway>
        <entry name='gw-repeat'/><entry name='gw-repeat'/>
      </ike-gateway></auto-key></entry></ipsec></tunnel></network><vsys>
        <entry name='vsys1'><profiles>
          <vulnerability><entry name='vuln'><rules>
            <entry name='sig-repeat'><severity><member>high</member></severity><cve><member>CVE-2099-1234</member></cve><future>preserve</future></entry>
            <entry name='sig-repeat'><severity><member>medium</member></severity></entry>
          </rules></entry></vulnerability>
          <spyware><entry name='spy'><rules>
            <entry name='spy-repeat'><action><default/></action></entry><entry name='spy-repeat'><action><allow/></action></entry>
          </rules></entry></spyware>
        </profiles></entry>
      </vsys></entry>
      <entry name='fw-b'><network><tunnel><ipsec><entry name='vpn'><auto-key><ike-gateway>
        <entry name='gw-repeat'/><entry name='gw-repeat'/>
      </ike-gateway></auto-key></entry></ipsec></tunnel></network><vsys>
        <entry name='vsys1'><profiles>
          <vulnerability><entry name='vuln'><rules>
            <entry name='sig-repeat'><severity><member>low</member></severity></entry>
          </rules></entry></vulnerability>
          <spyware><entry name='spy'><rules><entry name='spy-repeat'><action><drop/></action></entry></rules></entry></spyware>
        </profiles></entry>
      </vsys></entry>
    </devices></config>"""
    config = build_panos_config(source)
    derived = build_derived_views(config)
    accounting = build_source_accounting(config)
    vuln_rows = [row for row in config.source_inventory if row.source_path.endswith("/profiles/vulnerability/entry/rules/entry")]
    spyware_rows = [row for row in config.source_inventory if row.source_path.endswith("/profiles/spyware/entry/rules/entry")]
    gateway_rows = [row for row in config.source_inventory if row.source_path.endswith("/network/tunnel/ipsec/entry/auto-key/ike-gateway/entry")]

    assert [accounting.inventory_status(row) for row in vuln_rows] == ["PARTIAL", "EXTRACTED", "EXTRACTED"]
    assert [accounting.inventory_status(row) for row in spyware_rows] == ["EXTRACTED"] * 3
    assert [accounting.inventory_status(row) for row in gateway_rows] == ["EXTRACTED"] * 4
    assert next(item for item in accounting.coverage if item.domain == "vulnerability_rule").typed_objects == 3
    assert next(item for item in accounting.coverage if item.domain == "anti_spyware_rule").typed_objects == 3
    assert next(item for item in accounting.coverage if item.domain == "ipsec_ike_gateway_reference").typed_objects == 4

    config.security.vulnerability_profiles[0].rules.pop()
    config.security.anti_spyware_profiles[0].rules.pop()
    config.vpn.ipsec_tunnels[0].ike_gateways.pop()
    accounting = build_source_accounting(config)
    assert accounting.inventory_status(vuln_rows[1]) == "SOURCE_ONLY"
    assert accounting.inventory_status(spyware_rows[1]) == "SOURCE_ONLY"
    assert accounting.inventory_status(gateway_rows[1]) == "SOURCE_ONLY"


def test_routing_ipsec_and_interface_nested_accounting_preserves_unknown_and_unmatched_rows():
    source = """<config><devices><entry name='fw'><network>
      <virtual-router><entry name='vr'><protocol><redist-profile>
        <entry name='dup'><priority>1</priority><future-redist>keep</future-redist></entry>
        <entry name='dup'><priority>2</priority></entry>
      </redist-profile></protocol><routing-table><ip><static-route>
        <entry name='route'><destination>0.0.0.0/0</destination><path-monitor><monitor-destinations>
          <entry name='target'><source>198.51.100.1</source><destination>198.51.100.2</destination><future-target>keep</future-target></entry>
          <entry name='target'><destination>198.51.100.3</destination></entry>
        </monitor-destinations></path-monitor></entry>
      </static-route></ip></routing-table></entry></virtual-router>
      <tunnel><ipsec><entry name='vpn-a'><auto-key><proxy-id><entry name='dup'><local>10.0.0.0/24</local><remote>10.1.0.0/24</remote><future-proxy>keep</future-proxy></entry></proxy-id></auto-key></entry>
        <entry name='vpn-b'><auto-key><proxy-id><entry name='dup'><local>10.2.0.0/24</local><remote>10.3.0.0/24</remote></entry></proxy-id></auto-key></entry></ipsec></tunnel>
      <interface><aggregate-ethernet><entry name='ae1'><layer3><units><entry name='ae1.10'><ip><entry name='192.0.2.1/24'/></ip></entry></units></layer3></entry></aggregate-ethernet>
        <tunnel><units><entry name='tunnel.10.1'><ip><entry name='192.0.2.2/24'/></ip></entry></units></tunnel></interface>
      </network></entry></devices></config>"""
    analysis = PaloAltoSourceReporter().analyze_source(source)
    records = analysis.config.source_inventory
    accounting = analysis.accounting
    child_records = [row for row in records if row.source_path.endswith((
        "redist-profile/entry", "monitor-destinations/entry", "proxy-id/entry", "proxy-id-v6/entry", "ip/entry"))]
    assert len(child_records) == 8
    statuses = [accounting.inventory_status(row) for row in child_records]
    assert statuses.count("PARTIAL") == 3
    assert statuses.count("EXTRACTED") == 5

    coverage = {item.domain: item for item in accounting.coverage}
    assert coverage["redistribution_profile"].source_records == coverage["redistribution_profile"].typed_objects == 2
    assert coverage["route_path_monitor_target"].source_records == coverage["route_path_monitor_target"].typed_objects == 2
    assert coverage["ipsec_proxy_id"].source_records == coverage["ipsec_proxy_id"].typed_objects == 2
    assert coverage["interface_ipv4_address"].source_records == coverage["interface_ipv4_address"].typed_objects == 2

    unmatched = next(row for row in child_records if row.source_path.endswith("proxy-id/entry") and row.source_ancestry[-2][2] == 0)
    analysis.config.vpn.ipsec_tunnels[0].proxy_ids.clear()
    refreshed = build_source_accounting(analysis.config)
    assert refreshed.inventory_status(unmatched) == "SOURCE_ONLY"

    preview = build_panos_preview(analysis)
    preview_coverage = {item["domain"]: item for item in preview["extraction_coverage"]}
    assert preview_coverage["ipsec_proxy_id"]["source_records"] == 2
    output = BytesIO()
    export_panos_excel(analysis, output, profile="full")
    output.seek(0)
    rows = list(load_workbook(output, read_only=True, data_only=True)["Extraction Coverage"].values)
    assert any("ipsec_proxy_id" in str(row) and 2 in row for row in rows)


def test_management_service_routes_are_typed_scoped_and_reported_without_defaults():
    source = """<config><devices>
      <entry name='fw-a'><deviceconfig><system><route><service>
        <entry name='internet'><destination>198.51.100.10</destination><interface>ethernet1/1</interface></entry>
        <entry name='updates'><source>192.0.2.10</source><future-setting>retain</future-setting></entry>
      </service></route></system></deviceconfig></entry>
      <entry name='fw-b'><deviceconfig><system><route><service>
        <entry name='internet'><interface>ethernet1/2</interface></entry>
      </service></route></system></deviceconfig></entry>
    </devices></config>"""
    analysis = PaloAltoSourceReporter().analyze_source(source)
    config = analysis.config
    assert len(config.system.system_settings) == 2
    assert [route.name for item in config.system.system_settings for route in item.service_routes] == ["internet", "updates", "internet"]
    assert config.system.system_settings[1].service_routes[0].settings == {"interface": "ethernet1/2"}
    assert "service" in config.system.system_settings[0].route

    route_rows = [row for row in config.source_inventory if row.source_path.endswith("deviceconfig/system/route/service/entry")]
    assert len(route_rows) == 3
    assert all(analysis.accounting.inventory_status(row) == "EXTRACTED" for row in route_rows)
    coverage = next(row for row in analysis.accounting.coverage if row.domain == "management_service_route")
    assert (coverage.source_records, coverage.typed_objects) == (3, 3)

    preview = build_panos_preview(analysis)
    settings = preview["sections"]["system_settings"]
    assert settings[1]["service_routes"][0]["settings"] == {"interface": "ethernet1/2"}
    output = BytesIO()
    export_panos_excel(analysis, output, profile="full")
    output.seek(0)
    book = load_workbook(output, read_only=True, data_only=True)
    sheet_rows = list(book["System Settings"].values)
    headers = next(row for row in sheet_rows if "Name" in row)
    assert "Service Routes" in headers
    column = headers.index("Service Routes")
    routes_cell = next(row[column] for row in sheet_rows if len(row) > column and "internet" in str(row[column]))
    assert "198.51.100.10" in str(routes_cell)


def test_pbf_ike_and_interface_fields_are_exposed_and_secret_safe():
    source = """<config><devices><entry name='fw'><network><ike><gateway><entry name='ike-a'>
      <peer-address><fqdn>vpn.example</fqdn></peer-address><local-id><type>ipaddr</type><id>192.0.2.1</id></local-id>
      <peer-id><type>fqdn</type><id>peer.example</id></peer-id>
      <authentication><pre-shared-key><key>secret-value-must-not-appear</key></pre-shared-key><future-auth>retain</future-auth></authentication>
      <protocol><version>ikev2</version><ikev2><ike-crypto-profile>strong</ike-crypto-profile></ikev2></protocol>
    </entry></gateway></ike><interface><aggregate-ethernet><entry name='ae1'><layer3><ip><entry name='192.0.2.2/24'/></ip><future-l3>retain</future-l3></layer3></entry></aggregate-ethernet></interface>
    <vsys><entry name='vsys1'><rulebase><pbf><rules><entry name='pbf-a'>
      <from><zone><member>trust</member></zone><interface><member>ethernet1/1</member></interface></from>
      <action><forward><egress-interface>ethernet1/2</egress-interface><nexthop><ip-address>198.51.100.1</ip-address></nexthop>
        <monitor><enable>yes</enable><profile>monitor-a</profile><ip-address>198.51.100.2</ip-address></monitor><future-forward>retain</future-forward>
      </forward></action><enforce-symmetric-return><yes/></enforce-symmetric-return>
    </entry></rules></pbf></rulebase></entry></vsys></network></entry></devices></config>"""
    analysis = PaloAltoSourceReporter().analyze_source(source)
    gateway = analysis.config.vpn.ike_gateways[0]
    assert (gateway.peer_address_type, gateway.peer_address) == ("fqdn", "vpn.example")
    assert (gateway.local_id_type, gateway.local_id, gateway.peer_id_type, gateway.peer_id) == (
        "ipaddr", "192.0.2.1", "fqdn", "peer.example")
    assert gateway.authentication_method == "pre-shared-key"
    assert gateway.pre_shared_key_configured is True
    assert gateway.raw_extra["authentication"]["future-auth"] == "retain"
    assert "secret-value-must-not-appear" not in str(analysis.config.model_dump())
    ike_record = next(row for row in analysis.config.source_inventory if row.name == "ike-a")
    assert analysis.accounting.inventory_status(ike_record) == "PARTIAL"

    pbf = analysis.config.routing.pbf_rules[0]
    assert (pbf.from_zones, pbf.from_interfaces, pbf.egress_interface) == (["trust"], ["ethernet1/1"], "ethernet1/2")
    assert (pbf.nexthop_type, pbf.nexthop) == ("ip-address", "198.51.100.1")
    assert pbf.forwarding_monitor == {"enable": "yes", "profile": "monitor-a", "ip-address": "198.51.100.2"}
    assert pbf.raw_extra["action"]["forward"]["future-forward"] == "retain"
    assert analysis.config.network.interfaces[0].raw_extra["layer3"]["future-l3"] == "retain"
    assert analysis.accounting.inventory_status(next(row for row in analysis.config.source_inventory if row.name == "pbf-a")) == "PARTIAL"
    assert analysis.accounting.inventory_status(next(row for row in analysis.config.source_inventory if row.name == "ae1")) == "PARTIAL"

    preview = build_panos_preview(analysis)
    preview_pbf = preview["sections"]["pbf_rules"][0]
    assert preview_pbf["forwarding_monitor"] == pbf.forwarding_monitor
    output = BytesIO()
    export_panos_excel(analysis, output, profile="full")
    output.seek(0)
    book = load_workbook(output, read_only=True, data_only=True)
    pbf_rows = list(book["PBF Rules"].values)
    pbf_headers = next(row for row in pbf_rows if "Name" in row)
    assert "Forwarding Monitor" in pbf_headers and "Nexthop Type" in pbf_headers


def test_globalprotect_nested_entries_and_custom_application_signature_keep_scope_and_evidence():
    source = """<config><shared><application><entry name='custom-a'>
      <category>business-systems</category><signature><standard><entry name='sig-a'><pattern>host:x</pattern><future-signature>retain</future-signature></entry></standard></signature>
    </entry></application></shared><devices>
      <entry name='fw-a'><network><global-protect>
        <gateway><entry name='same'><client-auth><entry name='auth'><os>Windows</os><authentication-profile>ldap</authentication-profile></entry></client-auth>
          <remote-user-tunnel-configs><entry name='tunnel'><ip-pools><member>10.1.0.0/24</member></ip-pools><split-tunneling><include-domains><list><entry name='corp.example'/></list></include-domains><exclude-access-route><member>10.2.0.0/24</member></exclude-access-route></split-tunneling></entry></remote-user-tunnel-configs>
        </entry></gateway>
        <portal><entry name='portal'><portal-config><client-config><configs><entry name='config'><gateways><entry><gateway-type>external</gateway-type><gateway>gw.example</gateway><priority>1</priority></entry></gateways><app-configuration><future-app-setting>retain</future-app-setting></app-configuration></entry></configs></client-config></portal-config></entry></portal>
      </global-protect></network></entry>
      <entry name='fw-b'><network><global-protect><gateway><entry name='same'><client-auth><entry name='auth'><os>mac</os><authentication-profile>radius</authentication-profile></entry></client-auth>
        <remote-user-tunnel-configs><entry name='tunnel'><ip-pools><member>10.3.0.0/24</member></ip-pools></entry></remote-user-tunnel-configs>
      </entry></gateway></global-protect></network></entry>
    </devices></config>"""
    analysis = PaloAltoSourceReporter().analyze_source(source)
    assert len(analysis.config.vpn.globalprotect_gateways) == 2
    assert analysis.config.vpn.globalprotect_gateways[0].remote_user_tunnels[0].ip_pools == ["10.1.0.0/24"]
    portal = analysis.config.vpn.globalprotect_portals[0]
    assert portal.client_configs[0].gateways[0].gateway == "gw.example"
    assert portal.client_configs[0].app_configuration["future-app-setting"] == "retain"

    scoped = [row for row in analysis.config.source_inventory if row.source_path.endswith((
        "client-auth/entry", "remote-user-tunnel-configs/entry", "client-config/configs/entry", "gateways/entry"))]
    assert len(scoped) == 6
    assert all(analysis.accounting.inventory_status(row) == "EXTRACTED" for row in scoped)
    app = analysis.config.objects.custom_applications[0]
    assert app.signature["standard"]["entry"]["pattern"] == "host:x"
    assert app.signature["standard"]["entry"]["future-signature"] == "retain"
    assert "signature" not in app.raw_extra
    signature_record = next(row for row in analysis.config.source_inventory if row.source_path.endswith("signature/standard/entry"))
    assert analysis.accounting.inventory_status(signature_record) == "SOURCE_ONLY"
    preview = build_panos_preview(analysis)
    assert preview["sections"]["applications"][0]["signature"] == app.signature
    assert preview["sections"]["globalprotect_portals"][0]["client_configs"][0]["gateways"][0]["gateway"] == "gw.example"
    output = BytesIO()
    export_panos_excel(analysis, output, profile="full")
    output.seek(0)
    book = load_workbook(output, read_only=True, data_only=True)
    assert "Signature" in next(row for row in book["Custom Applications"].values if "Name" in row)
    assert any("gw.example" in str(value) for row in book["GP Portal Gateway Entries"].values for value in row)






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
    system = analysis.config.system.system_settings[0]
    assert system.ssh["profiles"]["mgmt-profiles"]["server-profiles"]["entry"]["ciphers"]["member"] == "aes256-ctr"
    assert system.update_schedule["threats"]["recurring"]["daily"]["at"] == "01:15"
    assert "secret-marker" not in str(analysis.config.model_dump())
    bgp = analysis.config.routing.virtual_routers[0].bgp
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
    analysis.config.network.zone_protection_profiles[0].scan.pop()
    fresh = build_source_accounting(analysis.config)
    scans = [row for row in analysis.config.source_inventory if row.source_path.endswith("zone-protection-profile/entry/scan/entry")]
    assert [fresh.inventory_status(row) for row in scans] == ["EXTRACTED", "SOURCE_ONLY"]
