import json

from fwmigrate.vendors.cisco_ftd.source_analysis import extract_cisco_ftd_source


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
