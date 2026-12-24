from fwmigrate.analysis.traffic.checkpoint_route_lookup import (
    configured_route_prefix, gateway_context, lookup_checkpoint_configured_routes,
)
from fwmigrate.vendors.checkpoint.model.gaia import CPGaiaInterface, CPGaiaStaticRoute, CPGaiaRouteNextHop
from fwmigrate.vendors.checkpoint.model.source import CheckPointConfig


def test_checkpoint_candidates_keep_scope_and_disabled_routes():
    interface = CPGaiaInterface(name="eth0", gateway="A", domain_uid="d1",
                               ipv4_address="192.0.2.1", mask_length=24, state="on")
    route = CPGaiaStaticRoute(gateway="B", domain_uid="d2", ipv4_destination="192.0.2.0/24",
                             enabled=False, next_hops=[CPGaiaRouteNextHop(gateway="192.0.2.254")])
    config = CheckPointConfig(gaia_interfaces=[interface], gaia_static_routes=[route])
    result = lookup_checkpoint_configured_routes(config, "192.0.2.10")
    assert result["winner"] is None
    assert len(result["candidates"]) == 2
    assert {row["effective_state"] for row in result["candidates"]} == {"CONFIGURED", "DISABLED"}
    scoped = lookup_checkpoint_configured_routes(config, "192.0.2.10", gateway=gateway_context(interface))
    assert len(scoped["candidates"]) == 1
    assert scoped["candidates"][0]["interface"] == "eth0"
    assert not lookup_checkpoint_configured_routes(config, "invalid")["valid"]


def test_checkpoint_family_defaults_remain_scoped_and_do_not_mutate_source():
    routes = [
        CPGaiaStaticRoute(routing_instance="default", address_family="ipv4", default=True,
                         enabled=True, next_hops=[CPGaiaRouteNextHop(gateway="192.0.2.1", enabled=True),
                                                 CPGaiaRouteNextHop(gateway="192.0.2.2", enabled=False)]),
        CPGaiaStaticRoute(routing_instance="blue", address_family="ipv4", default=True, enabled=False),
        CPGaiaStaticRoute(routing_instance="blue", address_family="ipv6", default=True, enabled=True,
                         next_hops=[CPGaiaRouteNextHop(gateway="2001:db8::1", enabled=True)]),
        CPGaiaStaticRoute(routing_instance="unknown", default=True),
    ]
    config = CheckPointConfig(gaia_static_routes=routes)
    v4 = lookup_checkpoint_configured_routes(config, "198.51.100.10")["candidates"]
    assert len(v4) == 3
    assert {(r["routing_instance"], r["effective_state"]) for r in v4} == {
        ("default", "CONFIGURED"), ("default", "DISABLED"), ("blue", "DISABLED"),
    }
    v6 = lookup_checkpoint_configured_routes(config, "2001:db8::10")["candidates"]
    assert [(r["destination"], r["routing_instance"]) for r in v6] == [("::/0", "blue")]
    assert configured_route_prefix(routes[-1]) is None
    assert routes[0].ipv4_destination is None and routes[2].ipv6_destination is None
