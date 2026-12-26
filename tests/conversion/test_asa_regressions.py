"""Section 44 Critical Regression Fixtures, PacketFlow Safety Tests, CLI & Unified Web API Integration."""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner

from fwmigrate.application.contracts import AnalysisResult
from fwmigrate.conversion.builtin import register_builtin_conversion_pairs
from fwmigrate.conversion.cache import ConversionCache
from fwmigrate.conversion.cisco_asa_to_fortigate import ASAFGMigrationOptions
from fwmigrate.conversion.cisco_asa_to_fortigate.converter import plan_migration as fg_plan_migration
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.naming import DeterministicNamingRegistry
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.nat import plan_nat as fg_plan_nat
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.objects import plan_network_objects_and_groups as fg_plan_objs
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.policies import plan_policies as fg_plan_pols
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.routes import plan_routes as fg_plan_routes
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.schedules import plan_schedules as fg_plan_scheds
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.services import plan_services_and_groups as fg_plan_svcs
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.source_scope import resolve_source_scope as fg_scope
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.topology import plan_topology as fg_plan_topo
from fwmigrate.conversion.cisco_asa_to_fortigate.validation.packet_flow import (
    PacketFlow,
    evaluate_packet_flow_on_source,
    evaluate_packet_flow_on_target,
)
from fwmigrate.conversion.cisco_asa_to_palo_alto import ASAPAMigrationOptions
from fwmigrate.conversion.engine import ConversionEngine
from fwmigrate.main import cli
from fwmigrate.vendors.cisco_asa.source_report import extract_cisco_asa_source
from fwmigrate.web import create_app


@pytest.fixture(scope="module", autouse=True)
def _register():
    register_builtin_conversion_pairs()


REGRESSION_FIXTURES = {
    "asa_single_context": (
        "interface GigabitEthernet0/0\n nameif inside\n security-level 100\n ip address 10.0.0.1 255.255.255.0\nobject network H1\n host 10.0.0.10\n",
        True,
    ),
    "asa_multiple_contexts": (
        "admin-context admin\ncontext c1\n allocate-interface GigabitEthernet0/0\nchangeto context c1\ninterface GigabitEthernet0/0\n nameif inside\n ip address 10.0.0.1 255.255.255.0\n",
        False,
    ),
    "asa_nested_network_groups": (
        "object network H1\n host 10.0.0.10\nobject-group network G1\n network-object object H1\nobject-group network G2\n group-object G1\n",
        True,
    ),
    "asa_circular_network_groups": (
        "object-group network GA\n group-object GB\nobject-group network GB\n group-object GA\n",
        False,
    ),
    "asa_inline_addresses": (
        "interface GigabitEthernet0/0\n nameif inside\n ip address 10.0.0.1 255.255.255.0\ninterface GigabitEthernet0/1\n nameif outside\n ip address 198.51.100.1 255.255.255.0\nroute outside 203.0.113.0 255.255.255.0 198.51.100.2\naccess-list IN extended permit tcp host 10.0.0.5 203.0.113.0 255.255.255.0 eq 443\naccess-group IN in interface inside\n",
        True,
    ),
    "asa_mixed_service_groups": (
        "object-group service MIXED\n service-object tcp destination eq 80\n service-object udp destination eq 53\n",
        True,
    ),
    "asa_source_destination_port_pairs": (
        "object-group service PAIRS\n service-object tcp source eq 1000 destination eq 80\n service-object tcp source eq 2000 destination eq 443\n",
        True,
    ),
    "asa_ipv4_ipv6_mixed_group": (
        "object network V4\n host 10.0.0.1\nobject network V6\n host 2001:db8::1\nobject-group network MIX\n network-object object V4\n network-object object V6\n",
        False,
    ),
    "asa_absolute_periodic_schedule": (
        "time-range TR_MIX\n absolute start 08:00 1 January 2026 end 18:00 31 December 2026\n periodic weekdays 08:00 to 18:00\n",
        False,
    ),
    "asa_vlan_subinterfaces": (
        "interface GigabitEthernet0/0\n no shutdown\ninterface GigabitEthernet0/0.20\n vlan 20\n nameif dmz\n ip address 172.16.20.1 255.255.255.0\n",
        True,
    ),
    "asa_nested_route_prefixes": (
        "interface GigabitEthernet0/0\n nameif inside\n ip address 10.0.0.1 255.255.255.0\ninterface GigabitEthernet0/1\n nameif outside\n ip address 198.51.100.1 255.255.255.0\ninterface GigabitEthernet0/2\n nameif dmz\n ip address 172.16.0.1 255.255.255.0\nroute outside 10.50.0.0 255.255.0.0 198.51.100.2\nroute dmz 10.50.1.0 255.255.255.0 172.16.0.2\n",
        True,
    ),
    "asa_ecmp_routes": (
        "interface GigabitEthernet0/1\n nameif outside\n ip address 198.51.100.1 255.255.255.0\ninterface GigabitEthernet0/2\n nameif dmz\n ip address 172.16.0.1 255.255.255.0\nroute outside 10.60.0.0 255.255.255.0 198.51.100.2 1\nroute dmz 10.60.0.0 255.255.255.0 172.16.0.2 1\n",
        True,
    ),
    "asa_tracked_routes": (
        "interface GigabitEthernet0/1\n nameif outside\n ip address 198.51.100.1 255.255.255.0\nsla monitor 1\n type echo protocol ipIcmpEcho 198.51.100.2 interface outside\ntrack 1 rtr 1 reachability\nroute outside 0.0.0.0 0.0.0.0 198.51.100.2 1 track 1\n",
        False,
    ),
    "asa_ingress_outbound_acl": (
        "interface GigabitEthernet0/0\n nameif inside\n ip address 10.0.0.1 255.255.255.0\ninterface GigabitEthernet0/1\n nameif outside\n ip address 198.51.100.1 255.255.255.0\nroute outside 203.0.113.0 255.255.255.0 198.51.100.2\naccess-list IN extended permit tcp any 203.0.113.0 255.255.255.0 eq 443\naccess-list OUT extended deny ip any any\naccess-group IN in interface inside\naccess-group OUT out interface outside\n",
        False,
    ),
    "asa_global_acl": (
        "interface GigabitEthernet0/0\n nameif inside\n ip address 10.0.0.1 255.255.255.0\naccess-list GLOB extended deny ip any any\naccess-group GLOB global\n",
        False,
    ),
    "asa_blocked_deny_then_permit": (
        "interface GigabitEthernet0/0\n nameif inside\n ip address 10.0.0.1 255.255.255.0\ninterface GigabitEthernet0/1\n nameif outside\n ip address 198.51.100.1 255.255.255.0\nroute outside 203.0.113.0 255.255.255.0 198.51.100.2\naccess-list IN extended deny ip object MISSING any\naccess-list IN extended permit tcp any 203.0.113.0 255.255.255.0 eq 443\naccess-group IN in interface inside\n",
        False,
    ),
    "asa_same_security_interfaces": (
        "same-security-traffic permit inter-interface\ninterface GigabitEthernet0/0\n nameif inside\n security-level 50\n ip address 10.0.0.1 255.255.255.0\ninterface GigabitEthernet0/2\n nameif dmz\n security-level 50\n ip address 172.16.0.1 255.255.255.0\n",
        True,
    ),
    "asa_management_only_interface": (
        "interface GigabitEthernet0/0\n nameif mgmt_if\n management-only\n ip address 192.168.10.1 255.255.255.0\naccess-list MGMT_IN extended permit ip any any\naccess-group MGMT_IN in interface mgmt_if\n",
        False,
    ),
    "asa_interface_pat": (
        "interface GigabitEthernet0/0\n nameif inside\n ip address 10.0.0.1 255.255.255.0\ninterface GigabitEthernet0/1\n nameif outside\n ip address 198.51.100.1 255.255.255.0\nobject network LAN\n subnet 10.0.0.0 255.255.255.0\n nat (inside,outside) dynamic interface\n",
        True,
    ),
    "asa_pool_pat": (
        "interface GigabitEthernet0/0\n nameif inside\n ip address 10.0.0.1 255.255.255.0\ninterface GigabitEthernet0/1\n nameif outside\n ip address 198.51.100.1 255.255.255.0\nobject network PATP\n range 198.51.100.10 198.51.100.20\nobject network LAN\n subnet 10.0.0.0 255.255.255.0\nnat (inside,outside) source dynamic LAN pat-pool PATP\n",
        True,
    ),
    "asa_dynamic_nat_without_pat": (
        "interface GigabitEthernet0/0\n nameif inside\n ip address 10.0.0.1 255.255.255.0\ninterface GigabitEthernet0/1\n nameif outside\n ip address 198.51.100.1 255.255.255.0\nobject network POOL1\n range 198.51.100.10 198.51.100.20\nobject network LAN\n subnet 10.0.0.0 255.255.255.0\nnat (inside,outside) source dynamic LAN POOL1\n",
        False,
    ),
    "asa_static_one_to_one_nat": (
        "interface GigabitEthernet0/0\n nameif inside\n ip address 10.0.0.1 255.255.255.0\ninterface GigabitEthernet0/1\n nameif outside\n ip address 198.51.100.1 255.255.255.0\nobject network SRV\n host 10.0.0.50\n nat (inside,outside) static 198.51.100.50\n",
        True,
    ),
    "asa_static_pat_same_port": (
        "interface GigabitEthernet0/0\n nameif inside\n ip address 10.0.0.1 255.255.255.0\ninterface GigabitEthernet0/1\n nameif outside\n ip address 198.51.100.1 255.255.255.0\nobject network SRV\n host 10.0.0.50\n nat (inside,outside) static 198.51.100.50 service tcp 443 443\n",
        True,
    ),
    "asa_static_pat_different_port": (
        "interface GigabitEthernet0/0\n nameif inside\n ip address 10.0.0.1 255.255.255.0\ninterface GigabitEthernet0/1\n nameif outside\n ip address 198.51.100.1 255.255.255.0\nobject network SRV\n host 10.0.0.50\n nat (inside,outside) static 198.51.100.50 service tcp 443 8443\n",
        True,
    ),
    "asa_identity_nat_precedence": (
        "interface GigabitEthernet0/0\n nameif inside\n ip address 10.0.0.1 255.255.255.0\ninterface GigabitEthernet0/1\n nameif outside\n ip address 198.51.100.1 255.255.255.0\nobject network LAN\n subnet 10.0.0.0 255.255.255.0\nobject network REM\n subnet 10.99.0.0 255.255.0.0\nnat (inside,outside) source static LAN LAN destination static REM REM\nnat (inside,outside) after-auto source dynamic LAN interface\n",
        True,
    ),
    "asa_twice_nat_overlap": (
        "interface GigabitEthernet0/0\n nameif inside\n ip address 10.0.0.1 255.255.255.0\ninterface GigabitEthernet0/1\n nameif outside\n ip address 198.51.100.1 255.255.255.0\nobject network S1\n subnet 10.0.0.0 255.255.255.0\nobject network S2\n host 198.51.100.20\nobject network D1\n host 172.16.1.10\nobject network D2\n host 198.51.100.30\nnat (inside,outside) source static S1 S2 destination static D2 D1\n",
        False,
    ),
    "asa_section2_dual_nat_match": (
        "interface GigabitEthernet0/0\n nameif inside\n ip address 10.0.0.1 255.255.255.0\ninterface GigabitEthernet0/1\n nameif outside\n ip address 198.51.100.1 255.255.255.0\nobject network HOST1\n host 10.0.0.10\n nat (inside,outside) static 198.51.100.10\nobject network LAN\n subnet 10.0.0.0 255.255.255.0\n nat (inside,outside) dynamic interface\n",
        True,
    ),
    "asa_nat_divert": (
        "interface GigabitEthernet0/0\n nameif inside\n ip address 10.0.0.1 255.255.255.0\ninterface GigabitEthernet0/1\n nameif outside\n ip address 198.51.100.1 255.255.255.0\nobject network SRV\n host 10.0.0.50\n nat (inside,outside) static 198.51.100.50\naccess-list IN extended permit tcp any host 10.0.0.50 eq 80\naccess-group IN in interface inside\n",
        False,
    ),
    "asa_no_proxy_arp": (
        "interface GigabitEthernet0/0\n nameif inside\n ip address 10.0.0.1 255.255.255.0\ninterface GigabitEthernet0/1\n nameif outside\n ip address 198.51.100.1 255.255.255.0\nobject network SRV\n host 10.0.0.50\n nat (inside,outside) static 198.51.100.50 no-proxy-arp\n",
        True,
    ),
    "asa_unidirectional_nat": (
        "interface GigabitEthernet0/0\n nameif inside\n ip address 10.0.0.1 255.255.255.0\ninterface GigabitEthernet0/1\n nameif outside\n ip address 198.51.100.1 255.255.255.0\nobject network SRV\n host 10.0.0.50\n nat (inside,outside) static 198.51.100.50 unidirectional\n",
        True,
    ),
    "asa_ikev1_site_to_site": (
        "interface GigabitEthernet0/0\n nameif inside\n ip address 10.0.0.1 255.255.255.0\ninterface GigabitEthernet0/1\n nameif outside\n ip address 198.51.100.1 255.255.255.0\naccess-list CR extended permit ip 10.0.0.0 255.255.255.0 10.20.0.0 255.255.255.0\ncrypto ikev1 policy 10\n authentication pre-share\n encryption aes-256\n hash sha256\n group 14\ncrypto ipsec ikev1 transform-set TS1 esp-aes-256 esp-sha256-hmac\ncrypto map CM 10 match address CR\ncrypto map CM 10 set peer 203.0.113.5\ncrypto map CM 10 set ikev1 transform-set TS1\ncrypto map CM interface outside\ntunnel-group 203.0.113.5 type ipsec-l2l\ntunnel-group 203.0.113.5 ipsec-attributes\n ikev1 pre-shared-key Secret\n",
        False,
    ),
    "asa_vpn_missing_psk": (
        "interface GigabitEthernet0/1\n nameif outside\n ip address 198.51.100.1 255.255.255.0\naccess-list CR extended permit ip 10.0.0.0 255.255.255.0 10.20.0.0 255.255.255.0\ncrypto ikev1 policy 10\n authentication pre-share\n encryption aes\n hash sha\n group 2\ncrypto ipsec ikev1 transform-set TS1 esp-aes esp-sha-hmac\ncrypto map CM 10 match address CR\ncrypto map CM 10 set peer 203.0.113.5\ncrypto map CM 10 set ikev1 transform-set TS1\ncrypto map CM interface outside\n",
        False,
    ),
    "asa_vpn_filter": (
        "interface GigabitEthernet0/0\n nameif inside\n ip address 10.0.0.1 255.255.255.0\ninterface GigabitEthernet0/1\n nameif outside\n ip address 198.51.100.1 255.255.255.0\naccess-list CR extended permit ip 10.0.0.0 255.255.255.0 10.20.0.0 255.255.255.0\naccess-list VF extended permit tcp 10.20.0.0 255.255.255.0 10.0.0.0 255.255.255.0 eq 443\ngroup-policy GP internal\ngroup-policy GP attributes\n vpn-filter value VF\ncrypto ikev1 policy 10\n authentication pre-share\n encryption aes\n hash sha\n group 2\ncrypto ipsec ikev1 transform-set TS1 esp-aes esp-sha-hmac\ncrypto map CM 10 match address CR\ncrypto map CM 10 set peer 203.0.113.5\ncrypto map CM 10 set ikev1 transform-set TS1\ncrypto map CM interface outside\ntunnel-group 203.0.113.5 type ipsec-l2l\ntunnel-group 203.0.113.5 general-attributes\n default-group-policy GP\n",
        False,
    ),
}


@pytest.mark.parametrize("name,entry", list(REGRESSION_FIXTURES.items()))
def test_section44_regression_fixtures_both_pairs(name: str, entry: tuple[str, bool]):
    cfg_text, expected_ready = entry
    analysis = extract_cisco_asa_source(cfg_text)
    ar = AnalysisResult(
        evidence_id=f"ev-{name}",
        source_digest=f"src-{name}",
        source_name=f"{name}.cfg",
        source_vendor="cisco_asa",
        analysis=analysis,
    )

    fg_map = {"interface_mapping": {"inside": "port1", "outside": "port2", "dmz": "port3", "GigabitEthernet0/0": "port1", "mgmt_if": "port1"}}
    fg_settings = {"authorized_configure_interfaces": ("port1", "port2", "port3"), "allow_default_route_egress": True, "allow_same_security_override": True}
    fg_s1 = ConversionEngine(cache=ConversionCache()).convert(ar, pair_id="cisco_asa_to_fortigate", scope="full", mappings=fg_map, target_settings=fg_settings)
    fg_s2 = ConversionEngine(cache=ConversionCache()).convert(ar, pair_id="cisco_asa_to_fortigate", scope="full", mappings=fg_map, target_settings=fg_settings)
    assert fg_s1.output.command_sha256 == fg_s2.output.command_sha256
    fg_ok = fg_s1.status.value == "ready" and not any(i["status"] == "blocked" for i in fg_s1.result["items"])
    assert fg_ok is expected_ready, f"{name} FG status={fg_s1.status} diags={[d['code'] for d in fg_s1.result['diagnostics']]}"

    pan_map = {
        "interface_mapping": {"inside": "ethernet1/1", "outside": "ethernet1/2", "dmz": "ethernet1/3", "GigabitEthernet0/0": "ethernet1/1", "mgmt_if": "ethernet1/1"},
        "zone_mapping": {"inside": "trust", "outside": "untrust", "dmz": "dmz", "mgmt_if": "mgmt"},
    }
    pan_settings = {"authorized_configure_interfaces": ("ethernet1/1", "ethernet1/2", "ethernet1/3"), "allow_default_route_egress": True, "allow_same_zone_security_collapse": True}
    pan_s1 = ConversionEngine(cache=ConversionCache()).convert(ar, pair_id="cisco_asa_to_palo_alto", scope="full", mappings=pan_map, target_settings=pan_settings)
    pan_s2 = ConversionEngine(cache=ConversionCache()).convert(ar, pair_id="cisco_asa_to_palo_alto", scope="full", mappings=pan_map, target_settings=pan_settings)
    assert pan_s1.output.command_sha256 == pan_s2.output.command_sha256
    pan_ok = pan_s1.status.value == "ready" and not any(i["status"] == "blocked" for i in pan_s1.result["items"])
    assert pan_ok is expected_ready, f"{name} PAN status={pan_s1.status} diags={[d['code'] for d in pan_s1.result['diagnostics']]}"


def test_bounded_packet_flow_equivalence_positive_negative_and_boundaries():
    cfg = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.1.0.1 255.255.255.0
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 198.51.100.1 255.255.255.248
route outside 0.0.0.0 0.0.0.0 198.51.100.2 1
object network WEB_REAL
  host 10.1.0.50
  nat (inside,outside) static 198.51.100.50 service tcp 443 8443
object network LAN
  subnet 10.1.0.0 255.255.255.0
  nat (inside,outside) dynamic interface
access-list INSIDE_IN extended deny tcp host 10.1.0.99 203.0.113.0 255.255.255.0 eq 443
access-list INSIDE_IN extended permit tcp 10.1.0.0 255.255.255.0 203.0.113.0 255.255.255.0 eq 443
access-group INSIDE_IN in interface inside
access-list OUTSIDE_IN extended permit tcp any object WEB_REAL eq 443
access-group OUTSIDE_IN in interface outside
"""
    analysis = extract_cisco_asa_source(cfg)
    opts = ASAFGMigrationOptions(
        interface_mapping={"inside": "port1", "outside": "port2"},
        authorized_configure_interfaces=("port1", "port2"),
        allow_default_route_egress=True,
    )
    plan = fg_plan_migration(analysis.config, analysis.derived, opts)
    ar = AnalysisResult(
        evidence_id="ev-pkt",
        source_digest="packet-flow",
        source_name="packet.cfg",
        source_vendor="cisco_asa",
        analysis=analysis,
    )
    session = ConversionEngine(cache=ConversionCache()).convert(
        ar,
        pair_id="cisco_asa_to_fortigate",
        scope="full",
        mappings={"interface_mapping": {"inside": "port1", "outside": "port2"}},
        target_settings={"authorized_configure_interfaces": ("port1", "port2"), "allow_default_route_egress": True},
    )
    assert not any(i["status"] == "blocked" for i in session.result["items"])

    scoped, _, _ = fg_scope(analysis.config, analysis.derived, opts)
    naming = DeterministicNamingRegistry(opts.target_vdom)
    objs = fg_plan_objs(scoped, naming, opts.target_vdom)
    svcs = fg_plan_svcs(scoped, naming, opts.target_vdom)
    scheds = fg_plan_scheds(scoped, naming, opts)
    topo = fg_plan_topo(scoped, naming, opts)
    routes = fg_plan_routes(scoped, analysis.derived, topo, opts)
    nat = fg_plan_nat(scoped, analysis.derived, naming, objs, svcs, topo, opts)
    pols = fg_plan_pols(scoped, naming, objs, svcs, scheds, topo, routes, opts)

    flows = [
        PacketFlow("inside", "10.1.0.10", "203.0.113.10", 6, 51000, 443),
        PacketFlow("inside", "10.1.0.99", "203.0.113.10", 6, 51001, 443),
        PacketFlow("inside", "10.1.0.10", "203.0.113.10", 6, 51002, 80),
        PacketFlow("outside", "203.0.113.77", "198.51.100.50", 6, 40000, 8443),
        PacketFlow("outside", "203.0.113.77", "198.51.100.50", 6, 40001, 443),
    ]
    for pkt in flows:
        src_r = evaluate_packet_flow_on_source(pkt, policies=pols, nat=nat, routes=routes, topology=topo)
        tgt_r = evaluate_packet_flow_on_target(pkt, plan, policies=pols, nat=nat, routes=routes, topology=topo)
        assert src_r.action == tgt_r.action, f"Action mismatch for {pkt}: {src_r} vs {tgt_r}"
        assert src_r.translated_destination_ip == tgt_r.translated_destination_ip
        assert src_r.translated_destination_port == tgt_r.translated_destination_port


def test_web_api_and_cli_integration_for_both_asa_pairs(tmp_path):
    cfg = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.1.0.1 255.255.255.0
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 198.51.100.1 255.255.255.248
route outside 0.0.0.0 0.0.0.0 198.51.100.2 1
object network LAN
  subnet 10.1.0.0 255.255.255.0
  nat (inside,outside) dynamic interface
access-list INSIDE_IN extended permit tcp object LAN any eq https
access-group INSIDE_IN in interface inside
"""
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()

    # Upload source through unified source session endpoint
    # Retired migration routes must return 404
    assert client.post("/api/migration/cisco_asa_to_fortigate/design/prepare", json={}).status_code == 404
    assert client.post("/api/migration/cisco_asa_to_fortigate/review", json={}).status_code == 404

    src_doc = {"vendor": "cisco_asa", "source_text": cfg}
    r_fg = client.post(
        "/api/conversion",
        json={
            "source": src_doc,
            "pair": "cisco_asa_to_fortigate",
            "scope": "full",
            "mappings": {"interface_mapping": {"inside": "port1", "outside": "port2"}},
            "target_settings": {"allow_default_route_egress": True},
        },
    )
    assert r_fg.status_code == 201, r_fg.get_data(as_text=True)
    fg_data = r_fg.get_json()
    assert fg_data["output"]["preview_lines"]
    r_exp = client.get(f"/api/conversion/{fg_data['conversion_id']}/export?revision={fg_data['revision']}&format=commands")
    assert r_exp.status_code == 200
    assert r_exp.data

    r_pan = client.post(
        "/api/conversion",
        json={
            "source": src_doc,
            "pair": "cisco_asa_to_palo_alto",
            "scope": "full",
            "mappings": {
                "interface_mapping": {"inside": "ethernet1/1", "outside": "ethernet1/2"},
                "zone_mapping": {"inside": "trust", "outside": "untrust"},
            },
            "target_settings": {"allow_default_route_egress": True},
        },
    )
    assert r_pan.status_code == 201, r_pan.get_data(as_text=True)
    pan_data = r_pan.get_json()
    assert any("set vsys vsys1 rulebase security rules" in c for c in pan_data["output"]["preview_lines"])

    in_file = tmp_path / "asa.cfg"
    in_file.write_text(cfg, encoding="utf-8")
    map_file = tmp_path / "map.yaml"
    map_file.write_text(json.dumps({"interface_mapping": {"inside": "port1", "outside": "port2"}, "allow_default_route_egress": True}), encoding="utf-8")
    out_dir = tmp_path / "fg_out"
    res = CliRunner().invoke(
        cli,
        ["migrate", "--source-vendor", "cisco_asa", "--target-vendor", "fortigate", "--input", str(in_file), "--output", str(out_dir), "--format", "conf", "--mappings", str(map_file)],
    )
    assert res.exit_code == 0, res.output
    assert (out_dir / "fortigate_config.conf").exists() or (out_dir / "fortigate_config_partial.conf").exists()
    assert not (out_dir / "deployable_config.conf").exists()
