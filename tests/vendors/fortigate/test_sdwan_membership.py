"""Regression coverage for omitted FortiOS SD-WAN zones."""

from fwmigrate.vendors.fortigate.model.network.sdwan import FGSDWANSettings, FGSDWANMember, FGSDWANZone
from fwmigrate.vendors.fortigate.relationships.topology.sdwan import resolve_sdwan_member_zone


def test_default_membership_preserves_raw_source():
    member = FGSDWANMember(seq_num=1, interface="wan2")
    sdwan = FGSDWANSettings(
        zones=[FGSDWANZone(name="virtual-wan-link"), FGSDWANZone(name="overlay")],
        members=[member],
    )
    before = member.model_dump()
    assert resolve_sdwan_member_zone(sdwan, member) == ("virtual-wan-link", "Default")
    assert member.model_dump() == before


def test_explicit_and_invalid_zone_membership():
    sdwan = FGSDWANSettings(zones=[FGSDWANZone(name="overlay")])
    explicit = FGSDWANMember(seq_num=1, interface="tunnel", zone="overlay")
    missing = FGSDWANMember(seq_num=2, interface="wan2", zone="missing")
    omitted = FGSDWANMember(seq_num=3, interface="wan3")
    malformed = FGSDWANMember(seq_num=4, interface="wan4", explicit_fields={"zone"})
    assert resolve_sdwan_member_zone(sdwan, explicit) == ("overlay", "Explicit")
    assert resolve_sdwan_member_zone(sdwan, missing) == ("missing", "Unresolved")
    assert resolve_sdwan_member_zone(sdwan, omitted) == ("virtual-wan-link", "Unresolved")
    assert resolve_sdwan_member_zone(sdwan, malformed) == (None, "Not reported")
    duplicate = FGSDWANSettings(zones=[FGSDWANZone(name="virtual-wan-link")] * 2)
    assert resolve_sdwan_member_zone(duplicate, omitted) == ("virtual-wan-link", "Ambiguous")


def test_sdwan_shared_semantics_preserve_order_and_multiple_targets():
    from fwmigrate.vendors.fortigate.model.network.sdwan import FGSDWANHealthCheck, FGSDWANHealthCheckSLA, FGSDWANService
    from fwmigrate.vendors.fortigate.reporting.network import (
        sdwan_health_values, sdwan_rule_values,
    )

    sdwan = FGSDWANSettings(members=[FGSDWANMember(seq_num=1, interface="wan1")])
    rule = FGSDWANService(id=90, priority_members=[1, 99], load_balance="enable")
    assert sdwan_rule_values(sdwan, rule, 2, None)["steering_strategy"] is None
    result = sdwan_rule_values(sdwan, rule, 2, "7.4.6")
    assert result["source_order"] == 2
    assert result["steering_strategy"] == "Manual"
    assert result["mode_origin"] == "Documented default"
    assert result["resolved_members"] == ["wan1 (#1)", "#99 (unresolved)"]
    assert rule.mode is None
    health = FGSDWANHealthCheck(name="probe", sla=[
        FGSDWANHealthCheckSLA(id=1, latency_threshold=10),
        FGSDWANHealthCheckSLA(id=2, latency_threshold=100),
    ])
    assert sdwan_health_values(sdwan, health)["latency"] is None
    assert sdwan_health_values(sdwan, health)["sla_target_count"] == 2


def test_sdwan_topology_restricts_to_network_connectivity():
    from fwmigrate.source_reporting.object_relationships import fortigate_owner_id
    from fwmigrate.vendors.fortigate.derived import build_derived_views
    from fwmigrate.vendors.fortigate.model.network.sdwan import FGSDWANHealthCheck, FGSDWANService
    from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
    from fwmigrate.vendors.fortigate.reporting.topology import sdwan_topology_rows

    sdwan = FGSDWANSettings(
        zones=[FGSDWANZone(name="internet"), FGSDWANZone(name="empty")],
        members=[FGSDWANMember(seq_num=1, interface="wan1", zone="internet", gateway="192.0.2.1")],
        services=[FGSDWANService(id=3, priority_members=[1, 99])],
        health_checks=[FGSDWANHealthCheck(name="probe", members=[1])],
    )
    config = FortiGateConfig(network={"sdwan_settings": [sdwan]})
    rows = sdwan_topology_rows(config, build_derived_views(config), sdwan,
                               fortigate_owner_id("sdwan", sdwan, 0))
    zone = next(row for row in rows if row["name"] == "internet")
    empty_zone = next(row for row in rows if row["name"] == "empty")
    member = next(row for row in rows if row["name"] == "wan1 (#1)")
    assert zone["relationship"] == "1 member"
    assert empty_zone["relationship"] == "No members"
    assert member["relationship"] == "Member"
    assert member["gateway"] == "192.0.2.1"
    assert member["parent_id"] == zone["id"]
    assert member["depth"] == 1
    assert not any(row["kind"] in {"Rule", "Health check", "Reference", "Member reference"} for row in rows)


def test_sdwan_topology_nested_vlan_pppoe_ipsec_aggregate_and_multivdom():
    from fwmigrate.source_reporting.object_relationships import fortigate_owner_id
    from fwmigrate.vendors.fortigate.derived import build_derived_views
    from fwmigrate.vendors.fortigate.model.network.interface import FGInterface
    from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
    from fwmigrate.vendors.fortigate.model.vpn.ipsec import FGIPsecPhase1
    from fwmigrate.vendors.fortigate.reporting.topology import sdwan_topology_rows

    config = FortiGateConfig(
        network={
            "interfaces": [
                FGInterface(name="wan1", vdom="root", type="physical", ip="10.0.0.1 255.255.255.0"),
                FGInterface(name="wan1", vdom="other", type="physical", ip="10.99.99.1 255.255.255.0"),
                FGInterface(name="wan2", vdom="root", type="physical", ip="192.0.2.2 255.255.255.0"),
                FGInterface(name="PPPoE_V500", vdom="root", type="vlan", mode="pppoe", interface="wan1", vlanid=500),
                FGInterface(name="HamWAN1-ALI", vdom="root", type="tunnel", interface="PPPoE_V500"),
                FGInterface(name="HamWAN2-ALI", vdom="root", type="tunnel", interface="wan2"),
                FGInterface(name="port1", vdom="root", type="physical"),
                FGInterface(name="port2", vdom="root", type="physical"),
                FGInterface(name="agg1", vdom="root", type="aggregate", members=["port1", "port2"]),
            ],
            "sdwan_settings": [
                FGSDWANSettings(
                    vdom="root",
                    zones=[
                        FGSDWANZone(name="virtual-wan-link"),
                        FGSDWANZone(name="SD-WAN"),
                        FGSDWANZone(name="SASE"),
                    ],
                    members=[
                        FGSDWANMember(seq_num=1, interface="wan2", gateway="192.0.2.1"),
                        FGSDWANMember(seq_num=2, interface="PPPoE_V500", gateway="198.51.100.1"),
                        FGSDWANMember(seq_num=3, interface="HamWAN2-ALI", zone="SD-WAN"),
                        FGSDWANMember(seq_num=4, interface="HamWAN1-ALI", zone="SD-WAN"),
                        FGSDWANMember(seq_num=5, interface="agg1", zone="SD-WAN"),
                    ],
                )
            ],
        },
        vpn={
            "ipsec_phase1": [
                FGIPsecPhase1(name="HamWAN1-ALI", vdom="root", interface="PPPoE_V500"),
                FGIPsecPhase1(name="HamWAN2-ALI", vdom="root", interface="wan2"),
            ],
        },
    )
    sdwan = config.network.sdwan_settings[0]
    rows = sdwan_topology_rows(config, build_derived_views(config), sdwan,
                               fortigate_owner_id("sdwan", sdwan, 0))
    by_id = {row["id"]: row for row in rows}
    shape = [(row["depth"], row["name"], row["kind"], row["relationship"]) for row in rows]
    assert shape == [
        (0, "virtual-wan-link", "Zone", "2 members"),
        (1, "wan2 (#1)", "Physical", "Member"),
        (1, "PPPoE_V500 (#2)", "VLAN / PPPoE", "Member"),
        (2, "wan1", "Physical", "Physical parent"),
        (0, "SD-WAN", "Zone", "3 members"),
        (1, "HamWAN2-ALI (#3)", "IPsec", "Member"),
        (2, "wan2", "Physical", "VPN underlay"),
        (1, "HamWAN1-ALI (#4)", "IPsec", "Member"),
        (2, "PPPoE_V500", "VLAN / PPPoE", "VPN underlay"),
        (3, "wan1", "Physical", "Physical parent"),
        (1, "agg1 (#5)", "Aggregate", "Member"),
        (2, "port1", "Physical", "Aggregate member"),
        (2, "port2", "Physical", "Aggregate member"),
        (0, "SASE", "Zone", "No members"),
    ]
    # Verify recursive parenting under HamWAN1-ALI: wan1 is child of PPPoE_V500, not HamWAN1-ALI.
    ham1_pppoe = next(r for r in rows if r["name"] == "PPPoE_V500" and r["depth"] == 2)
    ham1_wan1 = next(r for r in rows if r["name"] == "wan1" and r["depth"] == 3)
    assert ham1_wan1["parent_id"] == ham1_pppoe["id"]
    assert by_id[ham1_pppoe["parent_id"]]["name"] == "HamWAN1-ALI (#4)"
    # Verify VDOM isolation: root wan1 keeps root IP (normalized to CIDR), never other VDOM's IP.
    assert ham1_wan1["ip"] == "10.0.0.1/24"
    assert all(row["ip"] != "10.99.99.1 255.255.255.0" for row in rows)
