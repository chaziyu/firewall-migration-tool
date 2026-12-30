"""HA and management relationships preserve source evidence boundaries."""

from fwmigrate.source_reporting.object_relationships import fortigate_owner_id
from fwmigrate.source_reporting.route_relationships import pan_interface_id
from fwmigrate.source_reporting.system_relationships import (
    fortigate_system_relationships, heartbeat_pairs, pan_management_id, palo_alto_management_relationships,
)
from fwmigrate.vendors.fortigate.model.system.administration import FGAdministrator
from fwmigrate.vendors.fortigate.model.network.interface import FGInterface
from fwmigrate.vendors.fortigate.model.firewall.local_in import FGLocalInPolicy
from fwmigrate.vendors.fortigate.model.system.ha import FGHASettings
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.relationships.references import build_reference_index
from fwmigrate.vendors.palo_alto.relationships.references import build_reference_index as pan_index
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config


def test_heartbeat_pairs_preserve_priorities_and_missing_values():
    assert heartbeat_pairs("port1 100 port2 50") == [("port1", "100"), ("port2", "50")]
    assert heartbeat_pairs("port1 port2 50") == [("port1", None), ("port2", "50")]
    assert heartbeat_pairs('"ha port" 100') == [("ha port", "100")]


def test_fortigate_ha_does_not_link_ambiguous_interface_names():
    config = FortiGateConfig(
        network={
            "interfaces": [FGInterface(name="port1", vdom="a"), FGInterface(name="port1", vdom="b"), FGInterface(name="port2", vdom="b")],
        },
        system={"ha_settings": [FGHASettings(hbdev="port1 100 port2 50", monitor=["missing"])]},
    )
    identity = fortigate_owner_id("ha_config", config.system.ha_settings[0], 0)
    edges = fortigate_system_relationships(config, build_reference_index(config), "ha_config", identity)
    assert [e["status"] for e in edges] == ["ambiguous", "resolved", "unresolved"]
    assert edges[0]["target"] is None
    assert edges[1]["target"]["id"] == fortigate_owner_id("interfaces", config.network.interfaces[2], 2)


def test_local_in_and_administrator_scope_associations_are_not_access_grants():
    config = FortiGateConfig(
        network={"interfaces": [FGInterface(name="wan1", vdom="a"), FGInterface(name="wan1", vdom="b")]},
        firewall={
            "local_in_policies": [
                FGLocalInPolicy(policy_id=1, vdom="a", intf=["wan1"]),
                FGLocalInPolicy(policy_id=2, vdom="b", intf=["wan1"]),
                FGLocalInPolicy(policy_id=3, vdom="a", intf=["any"]),
            ],
        },
        system={
            "administrators": [FGAdministrator(name="admin-a", vdoms=["a"], trusthosts=["192.0.2.0 255.255.255.0"]),
                            FGAdministrator(name="admin-b", vdoms=["b"])],
        },
    )
    identity = fortigate_owner_id("interfaces", config.network.interfaces[0], 0)
    edges = fortigate_system_relationships(config, build_reference_index(config), "interfaces", identity)
    assert [e["name"] for e in edges] == ["1", "3", "admin-a"]
    assert edges[0]["status"] == "resolved"
    assert edges[1]["status"] == "reported"
    assert edges[2]["status"] == "reported"
    assert "192.0.2.0/24" in edges[2]["reason"]
    assert "not an interface access grant" in edges[2]["reason"]


def test_pan_management_profile_forward_and_reverse_reference():
    config = build_panos_config("""<config version="11.1.0"><devices><entry name="fw"><network>
    <interface><ethernet><entry name="ethernet1/1"><layer3><interface-management-profile>mgmt</interface-management-profile>
    </layer3></entry></ethernet></interface>
    <profiles><interface-management-profile><entry name="mgmt"><https>yes</https></entry></interface-management-profile></profiles>
    </network></entry></devices></config>""")
    iface = config.network.interfaces[0]
    profile = config.network.management_profiles[0]
    index = pan_index(config)
    edge, = palo_alto_management_relationships(config, index, "interface_topology", pan_interface_id(iface))
    assert edge["target"] == {"id": pan_management_id(profile), "section": "management_profiles"}
    edge, = palo_alto_management_relationships(config, index, "management_profiles", pan_management_id(profile))
    assert edge["target"] == {"id": pan_interface_id(iface), "section": "interface_topology"}
    assert edge["direction"] == "incoming"
