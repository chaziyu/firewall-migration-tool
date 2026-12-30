"""Read-only static route relationship evidence and routing scope regressions."""

from fwmigrate.source_reporting.object_relationships import fortigate_owner_id
from fwmigrate.source_reporting.route_relationships import (
    _gateway_evidence,
    fortigate_route_relationships,
    palo_alto_route_relationships,
    pan_route_id,
)
from fwmigrate.vendors.fortigate.model.network.interface import FGInterface
from fwmigrate.vendors.fortigate.model.routing.static_route import FGStaticRoute
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.relationships.references import build_reference_index
from fwmigrate.vendors.palo_alto.relationships.references import resolve_references
from fwmigrate.vendors.palo_alto.relationships.topology import build_topology_relationships
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config


def test_gateway_subnet_evidence_is_not_reachability():
    assert _gateway_evidence("r", "192.0.2.1", ["192.0.2.2 255.255.255.0"], "root")[0]["status"] == "derived"
    assert _gateway_evidence("r", "2001:db8::1", ["2001:db8::2/64"], "root")[0]["status"] == "derived"
    assert _gateway_evidence("r", "192.0.2.1", ["198.51.100.2/24"], "root")[0]["status"] == "review"
    assert _gateway_evidence("r", "192.0.2.1", ["192.0.2.2", "0.0.0.0/0"], "root")[0]["status"] == "unverified"
    assert _gateway_evidence("r", "0.0.0.0", ["192.0.2.2/24"], "root") == []


def test_fortigate_route_uses_scoped_interface_identity_and_vrf():
    config = FortiGateConfig(
        network={
            "interfaces": [
                FGInterface(name="wan1", vdom="a", vrf=2, ip="192.0.2.2/24"),
                FGInterface(name="wan1", vdom="b", vrf=2, ip="198.51.100.2/24"),
            ],
        },
        routing={
            "static_routes": [
                FGStaticRoute(seq_num=1, vdom="a", vrf=2, device="wan1", gateway="192.0.2.1"),
                FGStaticRoute(seq_num=2, vdom="a", vrf=3, device="wan1", gateway="192.0.2.1"),
                FGStaticRoute(seq_num=3, vdom="a", vrf=2, device="wan1", gateway="192.0.2.1", blackhole="enable"),
            ],
        },
    )
    index = build_reference_index(config)
    def edges(i):
        return fortigate_route_relationships(config, index, fortigate_owner_id("routes", config.routing.static_routes[i], i))
    assert edges(0)[0]["target"] == {"id": fortigate_owner_id("interfaces", config.network.interfaces[0], 0), "section": "interfaces"}
    assert any(edge["status"] == "derived" for edge in edges(0))
    assert any(edge["category"] == "Routing context evidence" and edge["status"] == "review" for edge in edges(1))
    assert not any(edge["category"] == "Gateway subnet evidence" for edge in edges(1))
    assert edges(2) == []


def test_panos_route_parent_and_interface_evidence():
    config = build_panos_config("""<config version="11.1.0"><devices><entry name="fw"><network>
      <interface><ethernet><entry name="ethernet1/1"><layer3><ip>
        <entry name="192.0.2.2/24"/></ip></layer3></entry></ethernet></interface>
      <virtual-router><entry name="vr-main"><interface><member>ethernet1/1</member></interface>
      <routing-table><ip><static-route><entry name="default"><destination>0.0.0.0/0</destination>
      <interface>ethernet1/1</interface><nexthop><ip-address>192.0.2.1</ip-address></nexthop>
      </entry></static-route></ip></routing-table></entry></virtual-router>
      </network></entry></devices></config>""")
    router = config.routing.virtual_routers[0]
    route = router.static_routes[0]
    refs, _ = resolve_references(config)
    _, topology = build_topology_relationships(config)
    edges = palo_alto_route_relationships(config, refs, topology, pan_route_id(router, route, 0, 0))
    assert edges[0]["name"] == "vr-main"
    assert edges[0]["target"]["section"] == "virtual_routers"
    assert any(edge["category"] == "Egress references" and edge["status"] == "resolved" for edge in edges)
    assert any(edge["category"] == "Gateway subnet evidence" and edge["status"] == "derived" for edge in edges)
