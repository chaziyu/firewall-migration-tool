"""Level 1 ASA Vendor Tests: Parser, Context Isolation, Group Resolution, NAT Ordering, Routes, ACLs, VPN."""

from fwmigrate.vendors.cisco_asa.source_report import extract_cisco_asa_source


def test_asa_vendor_parser_contexts_and_groups():
    cfg = """
admin-context admin
context prod
  allocate-interface GigabitEthernet0/0
  config-url disk0:/prod.cfg
changeto context prod
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.1.0.1 255.255.255.0
object network WEB1
  host 10.1.0.10
object-group network SERVERS
  network-object object WEB1
  network-object 10.1.0.20 255.255.255.255
object-group network OUTER
  group-object SERVERS
"""
    res = extract_cisco_asa_source(cfg)
    assert [c.name for c in res.config.contexts] == ["prod"]
    assert len(res.config.network_groups) == 2
    assert res.derived.group_address_families["prod:OUTER"] == "ipv4"
    assert res.derived.object_group_memberships["prod:SERVERS"] == ("WEB1", "10.1.0.20/32")


def test_asa_vendor_nat_three_section_ordering():
    cfg = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.1.0.1 255.255.255.0
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 198.51.100.1 255.255.255.0
object network HOST_SMALL
  host 10.1.0.10
  nat (inside,outside) static 198.51.100.10
object network NET_BIG
  subnet 10.1.0.0 255.255.255.0
  nat (inside,outside) dynamic interface
nat (inside,outside) source static HOST_SMALL HOST_SMALL
nat (inside,outside) after-auto source dynamic NET_BIG interface
"""
    res = extract_cisco_asa_source(cfg)
    by_section = {r.section: r for r in res.derived.nat.rules}
    assert all(r.ordering_status == "KNOWN" for r in res.derived.nat.rules)
    assert by_section["manual"].effective_order < by_section["after-auto"].effective_order


def test_asa_vendor_routes_acl_and_vpn_topology():
    cfg = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.10.0.1 255.255.255.0
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 198.51.100.1 255.255.255.248
sla monitor 10
  type echo protocol ipIcmpEcho 198.51.100.2 interface outside
track 1 rtr 10 reachability
route outside 0.0.0.0 0.0.0.0 198.51.100.2 1 track 1
access-list INSIDE_IN extended permit tcp any host 203.0.113.5 eq https
access-group INSIDE_IN in interface inside
access-list CRYPTO extended permit ip 10.10.0.0 255.255.255.0 10.20.0.0 255.255.255.0
crypto ikev1 policy 10
  authentication pre-share
  encryption aes-256
  hash sha256
  group 14
crypto ipsec ikev1 transform-set TS1 esp-aes-256 esp-sha256-hmac
crypto map CMAP 10 match address CRYPTO
crypto map CMAP 10 set peer 203.0.113.99
crypto map CMAP 10 set ikev1 transform-set TS1
crypto map CMAP interface outside
tunnel-group 203.0.113.99 type ipsec-l2l
tunnel-group 203.0.113.99 ipsec-attributes
  ikev1 pre-shared-key SecretKey123
"""
    res = extract_cisco_asa_source(cfg)
    assert len(res.derived.routes.routes) == 1
    assert res.derived.routes.routes[0].track_id == 1
    assert res.derived.routes.routes[0].resolved_sla is not None
    assert len(res.derived.acl_relationships.bindings) == 1
    assert len(res.derived.vpn.ipsec_topologies) == 1
    assert res.derived.vpn.ipsec_topologies[0].transform_sets[0].name == "TS1"
    # Secret must never remain unredacted
    assert "SecretKey123" not in str(res.config.model_dump())
