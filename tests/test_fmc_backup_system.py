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
