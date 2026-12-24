from fwmigrate.application.tsf.configuration import _compare_configs
from fwmigrate.vendors.palo_alto.model import (
    PANAddress, PANInterface, PANIKEGateway, PANIPsecTunnel, PANLogicalRouter,
    PANOSConfig, PANStaticRoute, PANVirtualRouter,
)
from fwmigrate.vendors.palo_alto.model.routing import PANBGPConfig, PANVRF


def test_selected_fields_compare_scoped_routes_interfaces_vpn_and_duplicates():
    def config(address, route, peer, local_as):
        return PANOSConfig(
            addresses=[PANAddress(name="duplicate", source_path="a", ip_netmask=address),
                       PANAddress(name="duplicate", source_path="b", ip_netmask=address)],
            interfaces=[PANInterface(name="ethernet1/1", source_path="i", ipv4_addresses=[address])],
            virtual_routers=[PANVirtualRouter(name="blue", source_path="vr",
                static_routes=[PANStaticRoute(name="default", destination=route)],
                bgp=PANBGPConfig(local_as=local_as))],
            logical_routers=[PANLogicalRouter(name="logical", source_path="lr",
                vrfs=[PANVRF(name="red", static_routes=[PANStaticRoute(name="default", destination=route)])])],
            ike_gateways=[PANIKEGateway(name="gw", source_path="gw", peer_address=peer,
                                       raw_extra={"secret": "synthetic-secret"})],
            ipsec_tunnels=[PANIPsecTunnel(name="tunnel", source_path="tun", ike_gateways=["gw"])],
        )
    result = _compare_configs(config("192.0.2.1/32", "0.0.0.0/0", "198.51.100.1", "64512"),
                              config("192.0.2.2/32", "192.0.2.0/24", "198.51.100.2", "64513"))
    domains = {domain["name"]: domain["rows"] for domain in result["domains"]}
    assert all(name in domains for name in ("Objects & Groups", "Interfaces", "Static Routes", "VPN", "Routing"))
    assert len(domains["Static Routes"]) == 2
    assert all(row["ambiguous_identity"] for row in domains["Objects & Groups"])
    assert "64513" in str(domains["Routing"])
    assert "198.51.100.2" in str(domains["VPN"])
    assert "synthetic-secret" not in str(result)
