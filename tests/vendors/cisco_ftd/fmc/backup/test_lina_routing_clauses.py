from fwmigrate.vendors.cisco_ftd.fmc.backup.lina_system import _RoutingStatements


def test_archived_routing_clauses_keep_process_and_native_spelling():
    routing = _RoutingStatements()
    routing.observe("router ospf 1", False)
    for line in ("no nsf Cisco helper", "no nsf ietf helper", "no capability lls"):
        assert routing.observe(line, True) == ("routing configuration", ["router ospf 1", line])
    assert routing.observe("bgp router-id vrf auto-assign", True) is None
    routing.observe("router bgp 65001", False)
    routing.observe("address-family ipv4 unicast", True)
    line = "bgp router-id vrf auto-assign"
    assert routing.observe(line, True) == (
        "routing configuration", ["router bgp 65001", "address-family ipv4 unicast", line])
    assert routing.observe("bgp router-id vrf unknown", True) is None
