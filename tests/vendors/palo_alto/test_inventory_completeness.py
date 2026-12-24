from pathlib import Path
from io import BytesIO

from openpyxl import load_workbook

from fwmigrate.vendors.palo_alto.export.excel import export_panos_excel
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config
from fwmigrate.vendors.palo_alto.source_accounting import build_source_accounting
from fwmigrate.vendors.palo_alto.native import build_derived_views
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
    coverage = {item.domain: item for item in accounting.coverage}

    assert (coverage["service"].source_records, coverage["service"].typed_objects) == (1, 1)
    assert coverage["service_group"].source_records == coverage["service_group"].typed_objects == 0
    assert coverage["ike_gateway"].source_records == coverage["ike_gateway"].typed_objects == 0
    assert coverage["management_service_route"].source_records == 1
    assert coverage["ipsec_ike_gateway_reference"].source_records == 1
    by_name = {item.name: item for item in analysis.config.security_rules + analysis.config.nat_rules}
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
    accounting = build_source_accounting(config, derived)
    assert [accounting.inventory_status(row) for row in prefix_records] == ["EXTRACTED"] * 3
    assert [accounting.inventory_status(row) for row in domain_records] == ["EXTRACTED", "PARTIAL", "EXTRACTED"]
    assert next(item for item in accounting.coverage if item.domain == "bgp_prefix_match").typed_objects == 3
    assert next(item for item in accounting.coverage if item.domain == "globalprotect_split_tunnel_include_domain").typed_objects == 3

    config.virtual_routers[0].bgp.import_rules[0].prefix_matches.pop()
    accounting = build_source_accounting(config, derived)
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
            coverage["ha_path_monitor_virtual_router"].typed_objects) == (1, 0)

    records = {row.name: row for row in analysis.config.source_inventory}
    assert analysis.accounting.inventory_status(records["uuid-pbf"]) == "EXTRACTED"
    assert analysis.accounting.inventory_status(records["partial-pbf"]) == "PARTIAL"
    assert analysis.accounting.inventory_status(records["uuid-default"]) == "EXTRACTED"
    assert analysis.accounting.inventory_status(records["partial-default"]) == "PARTIAL"
    assert analysis.accounting.inventory_status(records["nested-default"]) == "PARTIAL"
    assert analysis.config.pbf_rules[0].raw_extra["@attributes"]["uuid"] == "pbf-uuid"
    assert analysis.config.default_security_rules[0].raw_extra["@attributes"]["uuid"] == "default-uuid"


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
    accounting = build_source_accounting(config, derived)
    assert len(children) == 6
    assert all(accounting.inventory_status(row) == "EXTRACTED" for row in children)
    assert [item.ipv4_addresses for item in config.interfaces] == [["198.51.100.1/24"], ["198.51.100.1/24"]]
    assert [item.match_list[0]["filter"] for item in config.log_forwarding_profiles] == [
        "addr.src in 192.0.2.1", "addr.src in 192.0.2.1"]

    config.interfaces[0].ipv4_addresses = []
    config.log_forwarding_profiles[0].match_list = []
    config.system_settings[0].permitted_ip = []
    accounting = build_source_accounting(config, derived)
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
            <entry name='sig-repeat'><severity><member>high</member></severity><cve><member>CVE-2099-1234</member></cve></entry>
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
    accounting = build_source_accounting(config, derived)
    vuln_rows = [row for row in config.source_inventory if row.source_path.endswith("/profiles/vulnerability/entry/rules/entry")]
    spyware_rows = [row for row in config.source_inventory if row.source_path.endswith("/profiles/spyware/entry/rules/entry")]
    gateway_rows = [row for row in config.source_inventory if row.source_path.endswith("/network/tunnel/ipsec/entry/auto-key/ike-gateway/entry")]

    assert [accounting.inventory_status(row) for row in vuln_rows] == ["PARTIAL", "EXTRACTED", "EXTRACTED"]
    assert [accounting.inventory_status(row) for row in spyware_rows] == ["EXTRACTED"] * 3
    assert [accounting.inventory_status(row) for row in gateway_rows] == ["EXTRACTED"] * 4
    assert next(item for item in accounting.coverage if item.domain == "vulnerability_rule").typed_objects == 3
    assert next(item for item in accounting.coverage if item.domain == "anti_spyware_rule").typed_objects == 3
    assert next(item for item in accounting.coverage if item.domain == "ipsec_ike_gateway_reference").typed_objects == 4

    config.vulnerability_profiles[0].rules.pop()
    config.anti_spyware_profiles[0].rules.pop()
    config.ipsec_tunnels[0].ike_gateways.pop()
    accounting = build_source_accounting(config, derived)
    assert accounting.inventory_status(vuln_rows[1]) == "SOURCE_ONLY"
    assert accounting.inventory_status(spyware_rows[1]) == "SOURCE_ONLY"
    assert accounting.inventory_status(gateway_rows[1]) == "SOURCE_ONLY"
