from fwmigrate.analysis.traffic.checkpoint_route_lookup import gateway_context, lookup_checkpoint_configured_routes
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
