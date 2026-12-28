from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment
from fwmigrate.vendors.cisco_ftd.fmc.backup.lina_system import add_system_evidence
from fwmigrate.vendors.cisco_ftd.source_inventory import build_ftd_source_inventory
from fwmigrate.extraction.models import ExtractionStatus


def test_archived_management_and_vpn_statements_are_partial():
    config = map_deployment([], "1", "2")
    text = (
        "hostname test-fw\n"
        "ASA Version 9.18(2)\n"
        "ssh 192.0.2.0 255.255.255.0 inside\n"
        "http server enable 8443\n"
        "crypto map MAP interface outside\n"
        "crypto ikev2 enable outside\n"
        "tunnel-group 198.51.100.1 type ipsec-l2l\n"
        "tunnel-group 198.51.100.1 ipsec-attributes\n"
        " ikev2 remote-authentication pre-shared-key secret-marker\n"
        "webvpn\n"
        " enable outside\n"
        "group-policy TEST attributes\n"
        " enable not-a-webvpn-interface\n"
    )
    assert add_system_evidence(config, text, "config") == 6
    metadata = config.source_metadata
    assert metadata["lina_system_evidence"]["hostname_candidate"] == "test-fw"
    assert metadata["lina_system_evidence"]["lina_version_candidate"] == "9.18(2)"
    assert config.version is None
    assert config.management_settings[0].values == ["192.0.2.0", "255.255.255.0", "inside"]
    assert metadata["coverage"]["vpn"]["status"] == "PARTIAL"
    assert metadata["coverage"]["management"]["status"] == "PARTIAL"
    assert not config.s2s_vpn_topologies
    assert not config.ra_vpn_policies
    assert "secret-marker" not in config.model_dump_json()
    assert "not-a-webvpn-interface" not in config.model_dump_json()
    items = build_ftd_source_inventory(config)
    assert len(items) == 2
    assert all(item.status == ExtractionStatus.SOURCE_ONLY and item.requires_manual_review for item in items)


def test_conflicting_hostnames_do_not_establish_identity():
    config = map_deployment([], "1", "2")
    add_system_evidence(config, "hostname a\nhostname b\nssh 999.1.1.1 255.255.255.0 outside", "config")
    assert config.source_metadata["lina_system_evidence"]["hostname_candidate"] is None
    assert config.source_metadata["lina_system_evidence"]["hostname_conflict"]
    assert not config.management_settings


def test_logging_and_failover_keep_only_explicit_safe_fields():
    config = map_deployment([], "1", "2")
    text = (
        "logging enable\nlogging trap informational\nlogging host outside 192.0.2.2 udp/514\n"
        "logging host outside 192.0.2.3 tcp/70000\n"
        "logging host outside 192.0.2.4 tcp/6514 secure secret-marker\n"
        "no failover\nfailover lan unit primary\n"
    )
    assert add_system_evidence(config, text, "config") == 5
    assert [(item.name, item.values) for item in config.management_settings] == [
        ("logging enabled", ["true"]), ("logging trap", ["informational"]),
        ("logging host", ["outside", "192.0.2.2", "udp/514"]),
        ("failover enabled", ["false"]), ("failover unit", ["primary"]),
    ]
    assert "secret-marker" not in config.model_dump_json()


def test_routing_statements_preserve_parent_and_exclude_authentication_values():
    config = map_deployment([], "1", "2")
    text = ("router bgp 65001\n address-family ipv4 unicast\n"
            " neighbor 192.0.2.1 remote-as 65002\n neighbor 192.0.2.1 password secret-marker\n"
            " redistribute connected route-map ONLY\nrouter ospf 2\n network 192.0.2.0 255.255.255.0 area 0\n"
            "interface Ethernet1/1\n ospf authentication message-digest\n ospf message-digest-key 1 md5 secret-marker\n"
            " policy-route route-map ONLY\n!\n neighbor 192.0.2.5 activate\n")
    assert add_system_evidence(config, text, "member") == 8
    assert config.management_settings[2].values[:2] == ["router bgp 65001", "address-family ipv4 unicast"]
    assert "secret-marker" not in config.model_dump_json()
    assert config.source_metadata["coverage"]["routing"]["status"] == "PARTIAL"


def test_archived_bgp_and_ospf_clauses_remain_scoped_and_secret_free():
    config = map_deployment([], "1", "2")
    text = (
        "router bgp 65001\n bgp log-neighbor-changes\n distance bgp 20 200 200\n"
        " address-family ipv4 unicast\n neighbor 192.0.2.1 weight 100\n"
        " neighbor 192.0.2.1 transport path-mtu-discovery disable\n"
        " distribute-list FILTER out bgp 65002\n no auto-summary\n"
        " neighbor 192.0.2.1 password hidden-marker\n exit-address-family\n"
        "router ospf 2\n log-adj-changes detail\n no capability opaque\n"
        " no compatible rfc1583\n neighbor 192.0.2.1 weight 100\n"
        " authentication hidden-marker\n\n ignore lsa mospf\n"
        " unknown unsupported\n!\n no capability opaque\n"
    )
    add_system_evidence(config, text, "member")
    values = [setting.values for setting in config.management_settings]
    assert any(row[-1] == "neighbor 192.0.2.1 weight 100" for row in values)
    assert any(row == ["router bgp 65001", "address-family ipv4 unicast",
                       "neighbor 192.0.2.1 transport path-mtu-discovery disable"] for row in values)
    assert sum(row[-1] == "neighbor 192.0.2.1 weight 100" for row in values) == 1
    assert any(row == ["router ospf 2", "no capability opaque"] for row in values)
    assert any(row == ["router ospf 2", "ignore lsa mospf"] for row in values)
    assert config.source_metadata["lina_routing_accounting"]["secret_excluded"] == 2
    assert config.source_metadata["lina_routing_accounting"]["unrecognized"] == 2
    assert "hidden-marker" not in config.model_dump_json()


def test_auxiliary_settings_are_separate_and_allowlisted():
    from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import add_auxiliary_settings

    config = map_deployment([], "1", "2")
    add_auxiliary_settings(config, [
        ("device_info", {"model": "Example 10", "sw_version": "1.2", "password": "hidden-marker"}),
        ("ntp", ["192.0.2.1", "hidden-marker", "192.0.2.1"]),
        ("geolocation_country_list", {"1": {"name": "hidden-marker"}}),
        ("Other", None),
    ])
    add_system_evidence(config, "ntp server 192.0.2.2", "member")
    settings = config.management_settings
    assert settings[0].values == ["model=Example 10", "sw_version=1.2"]
    assert settings[1].values == ["192.0.2.1", "192.0.2.1"]
    assert settings[1].source_attributes["source_context"].endswith("/raw_data")
    assert any(item.values == ["192.0.2.2"] and item.source_attributes["source_plane"] == "fmc-backup-lina"
               for item in settings)
    assert "hidden-marker" not in str(config.model_dump())
    counts = config.source_metadata["auxiliary_accounting"]
    assert counts["ntp"]["unsupported_entries"] == 1
    assert counts["geolocation_country_list"]["dictionary_entries"] == 1
    assert counts["Other"]["unsupported"] == 1


def test_logging_timeouts_and_arp_keep_explicit_order_and_reasons():
    config = map_deployment([], "1", "2")
    add_system_evidence(config, """logging list SAMPLE level errors class auth
logging list SAMPLE level errors class auth
no logging message 123456
no logging message 123456
logging device-id string secret-marker
timeout conn 0:00:00 half-closed 0 udp 0:02:00 uauth 0:05:00 absolute
timeout conn 0:01:00 invalid suffix
timeout conn malformed
arp timeout 0
arp rate-limit 10
no arp permit-nonconnected
policy-map SAMPLE
 timeout 30
logging host outside 192.0.2.1 password secret-marker
""", "member")
    settings = config.management_settings
    assert [s.setting for s in settings[:4]] == ["logging list", "logging list", "logging message", "logging message"]
    timeout = next(s for s in settings if s.setting == "timeout")
    assert timeout.values == ["conn", "0:00:00", "half-closed", "0", "udp", "0:02:00",
                              "uauth", "0:05:00", "absolute"]
    assert [s.source_attributes["source_line_number"] for s in settings if s.setting == "timeout"] == [6, 7]
    assert next(s for s in settings if s.setting == "arp permit-nonconnected").values == ["false"]
    counts = config.source_metadata["lina_system_statement_counts"]
    assert counts["timeout.partial"] == 1 and counts["timeout.unsupported"] == 1
    assert counts["timeout.scoped_statement"] == 1
    assert counts["logging.sensitive_or_oversized"] == 2
    assert "secret-marker" not in config.model_dump_json()


def test_timeout_recovers_explicit_pairs_after_unknown_duration():
    from fwmigrate.vendors.cisco_ftd.fmc.backup.lina_system import _timeout_statement

    name, values, status, reason = _timeout_statement(
        "timeout unknown 0:02:00 uauth 0 absolute udp 0:01:00")
    assert (name, status, reason) == ("timeout", "partial", "unknown_setting")
    assert values == ["uauth", "0", "absolute", "udp", "0:01:00"]


def test_system_evidence_limit_accounts_for_truncated_statements():
    config = map_deployment([], "1", "2")
    add_system_evidence(config, "logging enable\n" * 4100, "member")
    assert len(config.management_settings) == 4096
    assert config.source_metadata["lina_system_evidence"]["evidence_limit_reached"]
