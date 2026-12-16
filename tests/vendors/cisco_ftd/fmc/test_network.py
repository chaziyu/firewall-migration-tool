import json

from fwmigrate.vendors.cisco_ftd.source_analysis import extract_cisco_ftd_source


def test_interfaces_and_zones_extract_physical_sub_portchannel_bvi_and_vti():
    bundle = {
        "format": "cisco-fmc-rest-export-v1",
        "source": "fmc-rest-api",
        "domain": {"id": "dom-1", "name": "Global"},
        "devices": [
            {
                "id": "dev-1",
                "name": "FTD-1",
                "resources": {
                    "ftd_interfaces": [
                        {
                            "id": "if-phys",
                            "name": "GigabitEthernet0/0",
                            "type": "PhysicalInterface",
                            "ifname": "outside",
                            "enabled": True,
                            "MTU": 1500,
                            "ipv4": {"static": {"address": "203.0.113.2", "netmask": "255.255.255.0"}},
                            "securityZone": {"id": "sz-out", "name": "OUTSIDE"},
                        },
                        {
                            "id": "if-sub",
                            "name": "Port-channel1.100",
                            "type": "SubInterface",
                            "vlanId": 100,
                            "ifname": "inside",
                            "enabled": False,
                            "securityZone": {"id": "sz-in", "name": "INSIDE"},
                        },
                        {"id": "if-bvi", "name": "BVI1", "type": "BridgeGroupInterface", "ifname": "dmz"},
                    ],
                    "virtual_tunnel_interfaces": [
                        {"id": "if-vti", "name": "Tunnel1", "type": "VTIInterface", "ifname": "vti1"}
                    ],
                },
            }
        ],
        "objects": {
            "securityzones": [
                {"id": "sz-out", "name": "OUTSIDE", "interfaces": [{"id": "if-phys", "name": "GigabitEthernet0/0"}]},
                {"id": "sz-in", "name": "INSIDE", "interfaces": [{"id": "if-sub", "name": "Port-channel1.100"}]},
            ]
        },
        "collection": {"status": "SUCCESS", "parts": []},
    }

    result = extract_cisco_ftd_source(json.dumps(bundle))
    ifaces = {i.source_id: i for i in result.config.source_interfaces}
    assert set(ifaces) == {"if-phys", "if-sub", "if-bvi", "if-vti"}
    assert ifaces["if-phys"].zone == "OUTSIDE"
    assert ifaces["if-phys"].address == "203.0.113.2/255.255.255.0"
    assert ifaces["if-phys"].shutdown is False
    assert ifaces["if-sub"].shutdown is True
    assert ifaces["if-sub"].source_attributes["vlan_id"] == 100
    assert ifaces["if-vti"].source_attributes["interface_family"] == "virtual_tunnel_interface"
    assert len(result.config.security_zones) == 2




def test_routing_separates_virtual_routers_and_avoids_vr_route_duplication():
    bundle = {
        "format": "cisco-fmc-rest-export-v1",
        "source": "fmc-rest-api",
        "domain": {"id": "dom-1", "name": "Global"},
        "devices": [
            {
                "id": "dev-1",
                "name": "FTD-1",
                "resources": {
                    # Collector fetches both device-level and VR-level static routes; rt-vr1 appears in both.
                    "ipv4_static_routes": [
                        {"id": "rt-global", "name": "Global-Default", "gatewayAddress": "192.0.2.1", "metricValue": 1},
                        {"id": "rt-vr1", "name": "VR1-Route", "gatewayAddress": "10.10.0.1", "metricValue": 5},
                    ],
                    "virtual_routers": [
                        {
                            "id": "vr-1",
                            "name": "Customer-VR",
                            "interfaces": [{"id": "if-1", "name": "inside"}],
                            "resources": {
                                "ipv4_static_routes": [
                                    {"id": "rt-vr1", "name": "VR1-Route", "gatewayAddress": "10.10.0.1", "metricValue": 5}
                                ],
                                "pbr_policies": [{"id": "pbr-1", "name": "PBR-1", "position": 1}],
                                "ecmp_zones": [{"id": "ecmp-1", "name": "ECMP-1", "interfaces": [{"id": "if-1"}]}],
                            },
                        }
                    ],
                },
            }
        ],
        "collection": {"status": "SUCCESS", "parts": []},
    }

    result = extract_cisco_ftd_source(json.dumps(bundle))
    routes = {r.source_id: r for r in result.config.routes}
    assert len(result.config.routes) == 2
    assert routes["rt-global"].virtual_router is None
    assert routes["rt-vr1"].virtual_router == "Customer-VR"
    assert len(result.config.virtual_routers) == 1
    assert len(result.config.policy_based_routes) == 1
    assert len(result.config.ecmp_zones) == 1
