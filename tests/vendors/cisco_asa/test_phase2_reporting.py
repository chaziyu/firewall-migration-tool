"""Unit tests for Cisco ASA Phase 2: address semantics, where-used, incoming refs & VPN inspector."""

from __future__ import annotations

from fwmigrate.source_reporting.object_relationships import (
    cisco_asa_address_references,
    cisco_asa_group_references,
)
from fwmigrate.source_reporting.object_semantics import AddressKind, DefinitionStatus
from fwmigrate.vendors.cisco_asa.address_semantics import (
    classify_address,
    classify_inline_endpoint,
    classify_name_alias,
)
from fwmigrate.vendors.cisco_asa.model.address import CiscoNameAlias, CiscoNetworkObject
from fwmigrate.vendors.cisco_asa.source_report import CiscoASASourceReporter
from fwmigrate.vendors.cisco_asa.vpn_inspector import build_cisco_asa_vpn_inspector
from fwmigrate.vendors.cisco_asa.where_used import search_cisco_asa_where_used


SAMPLE_ASA_CONFIG = """\
hostname ASA-PHASE2
names
name 198.51.100.10 PEER_ALIAS
!
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 203.0.113.1 255.255.255.0
!
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.10.0.1 255.255.255.0
!
object network HOST_WEB
 host 10.10.0.50
object network NET_LAN
 subnet 10.10.0.0 255.255.255.0
object network RNG_POOL
 range 10.10.0.100 10.10.0.120
object network FQDN_API
 fqdn api.example.com
object-group network GRP_SERVERS
 network-object object HOST_WEB
 network-object 10.20.0.0 255.255.255.0
object-group network GRP_OUTER
 group-object GRP_SERVERS
!
object service SVC_HTTPS
 service tcp destination eq https
!
access-list INSIDE_IN extended permit tcp object-group GRP_OUTER any eq https
access-list CRYPTO_ACL extended permit ip object NET_LAN 172.16.0.0 255.255.0.0
!
nat (inside,outside) source static HOST_WEB 203.0.113.50
!
route outside 172.16.0.0 255.255.0.0 PEER_ALIAS 1
!
crypto ipsec ikev1 transform-set TSET_LEGACY esp-3des esp-md5-hmac
crypto ikev1 policy 10
 authentication pre-share
 encryption aes
 hash sha
 group 2
 lifetime 86400
crypto map CMAP 10 match address CRYPTO_ACL
crypto map CMAP 10 set peer PEER_ALIAS
crypto map CMAP 10 set ikev1 transform-set TSET_LEGACY
crypto map CMAP 10 set pfs group2
crypto map CMAP interface outside
!
tunnel-group PEER_ALIAS type ipsec-l2l
tunnel-group PEER_ALIAS ipsec-attributes
 ikev1 pre-shared-key *****
"""


def test_address_semantics_classifications() -> None:
    host = classify_address(CiscoNetworkObject(name="h1", type="host", value="10.0.0.5"))
    assert host.address_kind == AddressKind.IP_HOST
    assert host.normalized_value == "10.0.0.5/32"
    assert host.definition_status == DefinitionStatus.VALID

    subnet = classify_address(CiscoNetworkObject(name="s1", type="subnet", value="10.0.0.0/24"))
    assert subnet.address_kind == AddressKind.IP_SUBNET
    assert subnet.normalized_value == "10.0.0.0/24"

    rng = classify_address(CiscoNetworkObject(name="r1", type="range", value="10.0.0.1-10.0.0.10"))
    assert rng.address_kind == AddressKind.IP_RANGE
    assert rng.normalized_value == "10.0.0.1-10.0.0.10"

    fqdn = classify_address(CiscoNetworkObject(name="f1", type="fqdn", value="*.example.com"))
    assert fqdn.address_kind == AddressKind.WILDCARD_FQDN

    alias = classify_name_alias(CiscoNameAlias(name="PEER_ALIAS", ip_address="198.51.100.10"))
    assert alias.address_kind == AddressKind.IP_HOST
    assert alias.normalized_value == "198.51.100.10/32"

    inline = classify_inline_endpoint("any4")
    assert inline.address_kind == AddressKind.SPECIAL
    assert inline.normalized_value == "any4"


def test_incoming_references_and_web_report_projection() -> None:
    reporter = CiscoASASourceReporter()
    analysis = reporter.analyze_source(SAMPLE_ASA_CONFIG)
    preview = reporter.build_preview(analysis)

    addrs = {row["name"]: row for row in preview["sections"]["addresses"]}
    assert addrs["HOST_WEB"]["address_kind"] == "ip_host"
    assert addrs["HOST_WEB"]["normalized_value"] == "10.10.0.50/32"
    assert addrs["HOST_WEB"]["object_id"]
    assert any(ref["reference_type"] == "group_membership" for ref in addrs["HOST_WEB"]["incoming_references"])
    assert any(ref["reference_type"] == "nat_reference" for ref in addrs["HOST_WEB"]["incoming_references"])

    groups = {row["name"]: row for row in preview["sections"]["address_groups"]}
    assert any(ref["reference_type"] == "group_membership" for ref in groups["GRP_SERVERS"]["incoming_references"])
    assert any(ref["reference_type"] == "policy_source" for ref in groups["GRP_OUTER"]["incoming_references"])

    group_edges = cisco_asa_group_references(analysis.config, analysis.derived.references)
    assert (None, "GRP_SERVERS") in group_edges
    all_refs = cisco_asa_address_references(analysis.config, analysis.derived.references)
    assert all_refs


def test_where_used_search_resolves_ip_groups_nat_routes_and_vpn() -> None:
    reporter = CiscoASASourceReporter()
    analysis = reporter.analyze_source(SAMPLE_ASA_CONFIG)

    res_ip = search_cisco_asa_where_used(analysis.config, "10.10.0.50")
    assert res_ip["vendor"] == "cisco_asa"
    assert res_ip["query_type"] == "ip"
    assert "HOST_WEB" in res_ip["resolved_objects"]
    assert "GRP_SERVERS" in res_ip["resolved_objects"]
    assert "GRP_OUTER" in res_ip["resolved_objects"]
    cats = {c["key"]: c for c in res_ip["categories"]}
    assert cats["addresses_and_groups"]["count"] >= 3
    assert cats["nat_vip_pools"]["count"] >= 1
    assert cats["policies"]["count"] >= 1

    res_alias = search_cisco_asa_where_used(analysis.config, "198.51.100.10")
    assert "PEER_ALIAS" in res_alias["resolved_objects"]
    alias_cats = {c["key"]: c for c in res_alias["categories"]}
    assert alias_cats["static_routes"]["count"] >= 1
    assert alias_cats["vpn_and_interfaces"]["count"] >= 2


def test_vpn_inspector_builds_4_layer_rows_and_weak_crypto_findings() -> None:
    reporter = CiscoASASourceReporter()
    analysis = reporter.analyze_source(SAMPLE_ASA_CONFIG)
    preview = reporter.build_preview(analysis)

    inspector = preview["sections"]["vpn_inspector"]
    assert len(inspector) == 1
    row = inspector[0]
    assert row["name"] == "CMAP #10"
    assert row["vpn_mode"] == "policy-based"
    assert row["ike_version"] == "1"
    assert row["tunnel_interface"] == "outside"
    assert row["phase2_count"] == 1
    assert row["policy_count"] == 1
    codes = {f["code"] for f in row["findings"]}
    assert "LEGACY_IKEV1" in codes
    assert "WEAK_CRYPTO" in codes
    assert row["health"] == "warning"

    direct = build_cisco_asa_vpn_inspector(analysis.config, analysis.derived)
    assert direct == inspector
