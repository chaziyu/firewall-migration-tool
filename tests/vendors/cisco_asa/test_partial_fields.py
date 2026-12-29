from fwmigrate.vendors.cisco_asa.parser import CiscoASAParser
from fwmigrate.vendors.cisco_asa.derived import build_asa_derived_views
from fwmigrate.vendors.cisco_asa.web_report.shared import build_source_sections
from fwmigrate.vendors.cisco_asa.source_report import extract_cisco_asa_source


def test_crypto_map_and_tunnel_authentication_preserve_explicit_scope():
    config = CiscoASAParser("""\
crypto map MAP 10 set pfs
crypto map MAP 10 set nat-t-disable
crypto map MAP 10 set reverse-route dynamic
crypto map MAP 20 set pfs group14
tunnel-group peer type ipsec-l2l
tunnel-group peer ipsec-attributes
 ikev2 local-authentication pre-shared-key 0 SYNTHETIC_LOCAL
 ikev2 remote-authentication pre-shared-key 7 SYNTHETIC_REMOTE
tunnel-group legacy ipsec-attributes
 ikev1 pre-shared-key SYNTHETIC_LEGACY
tunnel-group cert ipsec-attributes
 ikev2 local-authentication certificate TRUSTPOINT
 ikev2 remote-authentication eap
""").parse_raw()
    first, second = config.crypto_maps
    assert (first.pfs_enabled, first.pfs_group) == (True, None)
    assert first.nat_traversal_disabled is True
    assert (first.reverse_route, first.reverse_route_dynamic) == (True, True)
    assert (second.pfs_enabled, second.pfs_group) == (True, "group14")
    peer, legacy, cert = config.tunnel_groups
    assert peer.ikev1_psk_present is False
    assert (peer.ikev2_local_authentication, peer.ikev2_remote_authentication) == ("pre-shared-key", "pre-shared-key")
    assert peer.ikev2_local_psk_present and peer.ikev2_remote_psk_present
    assert legacy.ikev1_psk_present
    assert cert.ikev2_local_authentication == "certificate TRUSTPOINT"
    assert cert.ikev2_remote_authentication == "eap"
    assert cert.ikev2_local_psk_present is False
    assert "SYNTHETIC_" not in config.model_dump_json()


def test_vpn_portal_and_group_policy_settings_keep_scope():
    config = CiscoASAParser("""\
tunnel-group remote webvpn-attributes
 group-alias "Remote Users" enable
 group-url https://vpn.example.test disable
group-policy employees internal
group-policy employees attributes
 split-tunnel-all-dns enable
 webvpn
  customization value PORTAL
  anyconnect-essentials
webvpn
 cache
  disable
 error-recovery disable
 customization value GLOBAL
""").parse_raw()
    tunnel = config.tunnel_groups[0]
    assert [(p.value, p.enabled) for p in tunnel.portal_aliases] == [("Remote Users", True)]
    assert [(p.value, p.enabled) for p in tunnel.portal_urls] == [("https://vpn.example.test", False)]
    policy = config.group_policies[0]
    assert (policy.split_tunnel_all_dns, policy.webvpn_customization, policy.anyconnect_essentials) == ("enable", "PORTAL", True)
    web = config.webvpn_configs[0]
    assert (web.cache_enabled, web.error_recovery_enabled, web.customization) == (False, False, "GLOBAL")


def test_logging_lists_messages_hosts_and_snmp_groups():
    config = CiscoASAParser("""\
logging list selected message 106100-106102
logging list selected level warnings class vpn
logging trap selected
logging buffered informational
no logging message 106100
logging message 106101 level 3
no logging message 106102 standby
logging host outside 192.0.2.5 tcp/6514 secure reference-identity collector
snmp-server group operators v3 priv
snmp-server group readers v3 auth
""").parse_raw()
    items = config.logging_settings
    assert (items[0].criterion_type, items[0].message_id_start, items[0].message_id_end) == ("message", "106100", "106102")
    assert (items[1].criterion_level, items[1].event_class) == ("warnings", "vpn")
    assert (items[2].logging_list, items[2].severity) == ("selected", None)
    assert items[3].severity == "informational"
    assert (items[4].message_id_start, items[4].enabled) == ("106100", False)
    assert items[5].message_level == "3" and items[5].enabled is None
    assert items[6].standby_enabled is False
    assert (items[7].transport, items[7].port, items[7].secure, items[7].reference_identity) == ("tcp", 6514, True, "collector")
    assert [(s.group, s.version, s.security_level) for s in config.snmp_settings] == [
        ("operators", "3", "priv"), ("readers", "3", "auth"),
    ]
    assert all(not item.requires_manual_review for item in items)


def test_interface_and_mpf_fields_are_reported_and_invalid_options_remain_raw():
    config = CiscoASAParser("""\
interface Tunnel1
 tunnel mode ipsec ipv4
 ospf cost 30
 delay 100
policy-map global_policy
 class inspection
  priority
  flow-export event-type all destination 192.0.2.9
  flow-export event-type invalid destination 192.0.2.8
logging host outside 192.0.2.5 unexpected
""").parse_raw()
    interface = config.interfaces[0]
    assert (interface.tunnel_mode, interface.tunnel_address_family, interface.ospf_cost, interface.delay) == ("ipsec", "ipv4", 30, 100)
    section = config.policy_maps[0].classes[0]
    assert section.priority is True
    assert [(a.event_type, a.destination) for a in section.flow_export_actions] == [("all", "192.0.2.9")]
    assert section.raw_extra["unmodeled_lines"] == ["flow-export event-type invalid destination 192.0.2.8"]
    assert config.logging_settings[0].requires_manual_review
    source = build_source_sections(config, False)
    assert source["interfaces"][0]["ospf_cost"] == 30


def test_twice_nat_identity_source_and_destination_service_are_distinct():
    config = CiscoASAParser("""\
interface GigabitEthernet0/0
 nameif inside
interface GigabitEthernet0/1
 nameif outside
object network CLIENT
 host 192.0.2.10
object network PUBLIC
 host 198.51.100.10
object network SERVER
 host 192.0.2.20
object service MAPPED
 service tcp destination eq 8443
object service REAL
 service tcp destination eq 443
nat (inside,outside) source static CLIENT CLIENT destination static PUBLIC SERVER service MAPPED REAL
""").parse_raw()
    rule = config.nat_rules[0]
    assert not rule.identity_nat
    derived = build_asa_derived_views(config)
    assert not derived.nat.source_nat_pools
    vip = derived.nat.vips[0]
    assert (vip.mapped_service, vip.real_service, vip.protocol) == ("MAPPED", "REAL", "tcp")


def test_twice_nat_source_port_and_unresolved_service_stay_for_review():
    config = CiscoASAParser("""\
object network CLIENT
 host 192.0.2.10
object network PUBLIC
 host 198.51.100.10
object network SERVER
 host 192.0.2.20
object service SOURCE1
 service tcp source eq 1000
object service SOURCE2
 service tcp source eq 2000
nat (any,any) source static CLIENT CLIENT destination static PUBLIC SERVER service SOURCE1 SOURCE2
nat (any,any) source static CLIENT CLIENT destination static PUBLIC SERVER service MISSING SOURCE2
""").parse_raw()
    derived = build_asa_derived_views(config)
    assert all(v.mapped_service is None and v.real_service is None for v in derived.nat.vips)
    assert all(any("mapping is unknown" in issue for issue in v.issues) for v in derived.nat.vips)
    assert any(issue.reference_name == "MISSING" for issue in derived.nat_relationships.issues)


def test_encoded_preshared_keys_are_redacted_before_source_inventory():
    result = extract_cisco_asa_source("""\
tunnel-group peer ipsec-attributes
 ikev2 local-authentication pre-shared-key hex SYNTHETIC_HEX_SECRET
crypto map MAP 10 set ikev2 pre-shared-key hex SYNTHETIC_MAP_SECRET
""")
    assert result.config.tunnel_groups[0].ikev2_local_psk_present
    assert "SYNTHETIC_" not in result.config.model_dump_json()
    assert all("SYNTHETIC_" not in item.model_dump_json() for item in result.inventory_items)
