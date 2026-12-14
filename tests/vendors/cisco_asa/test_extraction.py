"""Unit tests for Cisco ASA Phase 1 parser, evaluator, and reference resolution fixes."""

from io import BytesIO

from openpyxl import load_workbook

from fwmigrate.vendors.cisco_asa.source_report import CiscoASASourceReporter, extract_cisco_asa_source


def test_name_aliases_extracted_and_resolved_across_subsystems_without_mutating_source():
    config_text = """\
names
name 10.10.0.0 NET_CORP description Corporate LAN
name 203.0.113.1 GW_ISP
name 198.51.100.10 ADM_HOST
name 192.0.2.50 PEER_HQ description HQ VPN Peer
!
interface GigabitEthernet0/0
 nameif inside
 security-level 100
 ip address 10.10.0.1 255.255.255.0
interface GigabitEthernet0/1
 nameif outside
 security-level 0
 ip address 203.0.113.2 255.255.255.248
!
object-group network GRP_ALIASES
 network-object NET_CORP 255.255.0.0
 network-object host ADM_HOST
!
nat (inside,outside) source static NET_CORP NET_CORP
route outside 0.0.0.0 0.0.0.0 GW_ISP 1
route inside NET_CORP 255.255.0.0 10.10.0.2 1
http ADM_HOST 255.255.255.255 inside
ssh NET_CORP 255.255.0.0 inside
!
access-list CRYPTO_ACL extended permit ip 10.10.0.0 255.255.0.0 172.16.0.0 255.255.0.0
crypto ipsec ikev1 transform-set TS_AES esp-aes esp-sha-hmac
crypto map CMAP 10 match address CRYPTO_ACL
crypto map CMAP 10 set peer PEER_HQ
crypto map CMAP 10 set ikev1 transform-set TS_AES
crypto map CMAP interface outside
tunnel-group 192.0.2.50 type ipsec-l2l
tunnel-group 192.0.2.50 ipsec-attributes
 ikev1 pre-shared-key SecretKey123
"""
    reporter = CiscoASASourceReporter()
    result = reporter.analyze_source(config_text)

    assert result.config.parse_errors == []
    assert result.derived.relationship_issues == ()
    assert result.config.system_settings.names_enabled is True
    assert [a.name for a in result.config.name_aliases] == ["NET_CORP", "GW_ISP", "ADM_HOST", "PEER_HQ"]
    assert result.config.name_aliases[0].ip_address == "10.10.0.0"
    assert result.config.name_aliases[0].description == "Corporate LAN"
    assert result.config.name_aliases[3].description == "HQ VPN Peer"

    # Source models preserve exact alias tokens (VendorConfig immutability)
    assert result.config.static_routes[0].gateway == "GW_ISP"
    assert result.config.static_routes[1].destination == "NET_CORP"
    assert result.config.management_access_rules[0].source == "ADM_HOST"
    assert result.config.crypto_maps[0].peers == ["PEER_HQ"]

    # Derived/Relationship layer resolves aliases accurately
    assert result.derived.group_address_families["__global__:GRP_ALIASES"] == "ipv4"
    assert result.derived.routes.routes[0].resolved_gateway == "203.0.113.1"
    assert result.derived.routes.routes[1].normalized_destination == "10.10.0.0/16"
    assert result.derived.vpn.ipsec_topologies[0].tunnel_groups[0].name == "192.0.2.50"

    # Neither `names` nor `name ...` appears as unsupported
    assert not any(
        item.raw_capture and (item.raw_capture.startswith("name ") or item.raw_capture == "names")
        for item in result.unsupported_items
    )

    buf = BytesIO()
    reporter.export_excel(result, buf, profile="full")
    buf.seek(0)
    wb = load_workbook(buf, data_only=True)
    assert "Name Aliases" in wb.sheetnames


def test_name_aliases_are_context_isolated():
    config_text = """\
context ctx_a
 allocate-interface GigabitEthernet0/0
context ctx_b
 allocate-interface GigabitEthernet0/1
changeto context ctx_a
name 10.1.0.0 ONLY_A
route outside 0.0.0.0 0.0.0.0 ONLY_A 1
changeto context ctx_b
route outside 0.0.0.0 0.0.0.0 ONLY_A 1
"""
    result = extract_cisco_asa_source(config_text)
    assert len(result.config.parse_errors) == 1
    assert result.config.parse_errors[0]["source_context"] == "ctx_b"
    assert result.config.parse_errors[0]["section"] == "route"


def test_acl_object_group_alignment_and_protocol_group_ports():
    config_text = """\
object network WEB01
 host 10.0.0.10
object network APP01
 host 10.0.0.20
object-group network SRC_NET
 network-object 192.168.1.0 255.255.255.0
object-group network DST_NET
 network-object object APP01
object service SVC_SSH
 service tcp destination eq ssh
object-group service DST_PORTS tcp
 port-object eq https
object-group service SRC_PORTS tcp
 port-object eq 1024
object-group service CAPWAP_TCP_UDP tcp-udp
 port-object eq 5246
object-group protocol TCPUDP
 protocol-object tcp
 protocol-object udp
access-list IN_ACL extended permit tcp object-group SRC_NET object-group DST_NET object-group DST_PORTS
access-list IN_ACL extended permit tcp object-group SRC_NET object-group DST_NET object SVC_SSH
access-list IN_ACL extended permit tcp object-group SRC_NET object WEB01 object SVC_SSH
access-list IN_ACL extended permit tcp object-group SRC_NET object-group SRC_PORTS object-group DST_NET
access-list IN_ACL extended permit object-group TCPUDP any4 object WEB01 eq domain
access-list IN_ACL extended permit object-group TCPUDP object-group SRC_NET object WEB01 object-group CAPWAP_TCP_UDP
access-list IN_ACL extended deny object-group TCPUDP object-group SRC_NET any4 eq www log disable
"""
    result = extract_cisco_asa_source(config_text)
    assert result.config.parse_errors == []
    assert result.derived.relationship_issues == ()

    r0, r1, r2, r3, r4, r5, r6 = result.config.access_rules

    # 1. object-group <dst_net> object-group <dst_svc>
    assert r0.source_port is None
    assert r0.destination_endpoint.type == "object-group"
    assert r0.destination_endpoint.value == "DST_NET"
    assert r0.destination_port.operator == "object-group"
    assert r0.destination_port.object_name == "DST_PORTS"

    # 2. object-group <dst_net> object <dst_svc>
    assert r1.source_port is None
    assert r1.destination_endpoint.value == "DST_NET"
    assert r1.destination_port.operator == "object"
    assert r1.destination_port.object_name == "SVC_SSH"

    # 3. object <dst_net> object <dst_svc>
    assert r2.source_port is None
    assert r2.destination_endpoint.value == "WEB01"
    assert r2.destination_port.operator == "object"
    assert r2.destination_port.object_name == "SVC_SSH"

    # 4. Genuine source port <src_svc> <dst_net> must NOT be swapped
    assert r3.source_port.operator == "object-group"
    assert r3.source_port.object_name == "SRC_PORTS"
    assert r3.destination_endpoint.value == "DST_NET"
    assert r3.destination_port is None

    # 5-7. object-group protocol with port specs and log disable
    assert r4.destination_endpoint.value == "WEB01"
    assert r4.destination_port.operator == "eq"
    assert r4.destination_port.values == ["domain"]
    assert not r4.raw_extra

    assert r5.source_port is None
    assert r5.destination_endpoint.value == "WEB01"
    assert r5.destination_port.operator == "object-group"
    assert r5.destination_port.object_name == "CAPWAP_TCP_UDP"
    assert not r5.raw_extra

    assert r6.destination_endpoint.value == "any4"
    assert r6.destination_port.operator == "eq"
    assert r6.destination_port.values == ["www"]
    assert r6.log_enabled is False
    assert not r6.raw_extra


def test_manual_nat_inline_ips_object_nat_service_pppoe_and_vpn_filter_none():
    config_text = """\
interface GigabitEthernet0/0
 nameif inside
 security-level 100
 ip address 10.0.0.1 255.255.255.0
interface GigabitEthernet0/1
 no shutdown
interface GigabitEthernet0/1.500
 nameif wan_pppoe
 security-level 0
 pppoe client vpdn group UNIFI
 pppoe client route distance 10
 ip address pppoe setroute
interface GigabitEthernet0/2
 no shutdown
interface GigabitEthernet0/2.600
 nameif wan_pppoe_static
 security-level 0
 ip address 198.51.100.29 255.255.255.255 pppoe setroute
!
object network LAN_SUBNET
 subnet 10.0.0.0 255.255.255.0
object network TFTP_HOST
 host 10.0.0.50
 nat (inside,wan_pppoe) static interface net-to-net no-proxy-arp service udp tftp tftp
!
nat (inside,wan_pppoe) source static LAN_SUBNET LAN_SUBNET destination static 172.18.0.0 172.18.0.0 no-proxy-arp route-lookup
nat (inside,wan_pppoe) source dynamic 10.0.0.5 198.51.100.50
nat (inside,wan_pppoe) source static 2001:db8:1::/64 2001:db8:2::/64
!
group-policy GP_RA internal
group-policy GP_RA attributes
 vpn-filter none
"""
    result = extract_cisco_asa_source(config_text)
    assert result.config.parse_errors == []
    assert result.derived.relationship_issues == ()

    pppoe_if = next(i for i in result.config.interfaces if i.nameif == "wan_pppoe")
    assert pppoe_if.ip_mode == "pppoe"
    assert pppoe_if.pppoe_setroute is True
    assert pppoe_if.pppoe_vpdn_group == "UNIFI"
    assert pppoe_if.pppoe_route_distance == 10
    assert not pppoe_if.raw_extra

    pppoe_static = next(i for i in result.config.interfaces if i.nameif == "wan_pppoe_static")
    assert pppoe_static.ip_mode == "pppoe"
    assert pppoe_static.ip == "198.51.100.29"
    assert pppoe_static.mask == "255.255.255.255"
    assert pppoe_static.pppoe_setroute is True
    assert not pppoe_static.raw_extra

    tftp_nat = next(r for r in result.config.nat_rules if r.owning_object == "TFTP_HOST")
    assert (tftp_nat.service_protocol, tftp_nat.original_service, tftp_nat.translated_service) == ("udp", "tftp", "tftp")
    assert not tftp_nat.raw_extra

    manual_nats = [r for r in result.config.nat_rules if r.section == "manual"]
    assert len(manual_nats) == 3
    assert all(r.extraction_status != "PARSE_ERROR" and not r.raw_extra for r in manual_nats)

    gp = result.config.group_policies[0]
    assert gp.vpn_filter_acl is None
    assert gp.vpn_filter_cleared is True


def test_trustpoint_fqdn_webvpn_hsts_and_mpf_user_statistics():
    config_text = """\
crypto ca trustpoint TP_FQDN
 enrollment terminal
 fqdn fw.example.com
crypto ca trustpoint TP_NONE
 enrollment terminal
 fqdn none
!
webvpn
 enable outside
 hsts
  enable
  max-age 31536000
  include-sub-domains
  no preload
!
policy-map global_policy
 class class-default
  user-statistics accounting
"""
    result = extract_cisco_asa_source(config_text)
    assert result.config.parse_errors == []

    tp_fqdn = next(t for t in result.config.trustpoint_records if t.name == "TP_FQDN")
    assert tp_fqdn.fqdn == "fw.example.com"
    assert not tp_fqdn.raw_extra

    tp_none = next(t for t in result.config.trustpoint_records if t.name == "TP_NONE")
    assert tp_none.fqdn is None
    assert not tp_none.raw_extra

    wv = result.config.webvpn
    assert wv.hsts_enabled is True
    assert wv.hsts_max_age == 31536000
    assert wv.hsts_include_sub_domains is True
    assert wv.hsts_preload is False
    assert not wv.raw_extra

    cls = result.config.policy_maps[0].classes[0]
    assert cls.user_statistics_accounting is True
    assert not cls.raw_extra

from fwmigrate.vendors.cisco_asa.transcript import clean_cisco_asa_transcript


def test_clean_cisco_asa_transcript_returns_clean_config_unchanged():
    clean = (
        "ASA Version 9.16(4)\n"
        "hostname fw1\n"
        "interface GigabitEthernet0/0\n"
        " nameif outside\n"
        " security-level 0\n"
        " ip address 192.0.2.1 255.255.255.0\n"
    )
    assert clean_cisco_asa_transcript(clean) is clean
    crlf = clean.replace("\n", "\r\n")
    assert clean_cisco_asa_transcript(crlf) is crlf


def test_clean_cisco_asa_transcript_strips_prompts_pagers_and_preserves_changeto():
    raw = (
        "ASA/pri/act# terminal pager 0\r\n"
        "ASA/pri/act# show running-config\r\n"
        "\x1b[0mASA Version 9.16(4)\r\n"
        "interface GigabitEthernet0/0\r\n"
        " nameif outside\r\n"
        "<--- More --->\r              \r"
        " security-level 0\r\n"
        "ASA/admin# changeto context ctx1\r\n"
        "ASA/ctx1/act# show running-config\r\n"
        "object network web\r\n"
        "---More---\r\n"
        " host 10.0.0.10\r\n"
        "ASA/ctx1/act# \r\n"
    ).replace("---More---", "--More--")
    cleaned = clean_cisco_asa_transcript(raw)
    assert clean_cisco_asa_transcript(cleaned) == cleaned
    assert "<--- More --->" not in cleaned
    assert "--More--" not in cleaned
    assert "\x1b" not in cleaned
    assert "changeto context ctx1\n" in cleaned
    assert "ASA/pri/act#" not in cleaned

    result = extract_cisco_asa_source(raw)
    assert any(item.name == "GigabitEthernet0/0" and item.security_level == 0 for item in result.config.interfaces)
    assert any(obj.name == "web" and obj.source_context == "ctx1" for obj in result.config.network_objects)
