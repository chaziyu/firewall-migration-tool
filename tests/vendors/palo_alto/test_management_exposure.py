"""Synthetic management exposure and GlobalProtect port regressions."""

from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from fwmigrate.vendors.palo_alto.model.network.interface import PANInterface
from fwmigrate.vendors.palo_alto.model.network.management_profile import PANInterfaceManagementProfile
from fwmigrate.vendors.palo_alto.model.network.zone import PANZone
from fwmigrate.vendors.palo_alto.model.firewall.security_rule import PANSecurityRule
from fwmigrate.vendors.palo_alto.model.vpn.globalprotect import PANGlobalProtectGateway
from fwmigrate.vendors.palo_alto.model.nat.rule import PANNATRule
from fwmigrate.vendors.palo_alto.model.nat.translation import PANDestinationTranslation
from fwmigrate.vendors.palo_alto.model.objects.address import PANAddress
from fwmigrate.vendors.palo_alto.relationships.models import PANRelationshipResult
from fwmigrate.vendors.palo_alto.relationships.topology import PANInterfaceTopologyEntry
from fwmigrate.vendors.palo_alto.security_audit import find_paloalto_exposure
from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope, pan_scope_identity


def test_loopback_public_address_is_not_public_path_and_gp_port_is_correct():
    device = PANSourceScope(kind="device", name="synthetic", device_name="synthetic")
    vsys = PANSourceScope(kind="vsys", name="vsys1", vsys="vsys1", device_name="synthetic")
    other = PANSourceScope(kind="vsys", name="vsys1", vsys="vsys1", device_name="other")
    names = ("ethernet1/1", "loopback.1", "loopback.2", "loopback.3")
    ips = ("8.8.8.8/32", "8.8.4.4/32", "9.9.9.9/32", "1.1.1.1/32")
    from fwmigrate.vendors.palo_alto.model.firewall.config import PANFirewallConfig
    from fwmigrate.vendors.palo_alto.model.nat.config import PANNATConfig
    from fwmigrate.vendors.palo_alto.model.network.config import PANNetworkConfig
    from fwmigrate.vendors.palo_alto.model.objects.config import PANObjectConfig
    from fwmigrate.vendors.palo_alto.model.vpn.config import PANVPNConfig
    config = PANOSConfig(
        scopes=[device, vsys, other],
        network=PANNetworkConfig(
            interfaces=[PANInterface(name=name, source_path="synthetic", scope=device) for name in names],
            management_profiles=[PANInterfaceManagementProfile(name="mgmt", source_path="synthetic", scope=device,
                                                                protocols={"https": "yes", "ssh": "yes"})],
            zones=[PANZone(name="Untrust", scope=vsys, members=[names[0]]),
                   PANZone(name="VPN", scope=vsys, members=list(names[1:]))],
        ),
        vpn=PANVPNConfig(
            globalprotect_gateways=[PANGlobalProtectGateway(name="gp", scope=vsys, local_interface=names[1]),
                                    PANGlobalProtectGateway(name="foreign", scope=other, local_interface=names[2])],
        ),
        firewall=PANFirewallConfig(
            security_rules=[PANSecurityRule(name="inbound", source_path="synthetic", scope=vsys,
                from_zones=["Untrust"], to_zones=["VPN"], source=["any"], destination=["any"],
                application=["any"], service=["any"], action="allow")],
        ),
        objects=PANObjectConfig(
            addresses=[PANAddress(name="loopback-object", source_path="synthetic", scope=vsys, ip_netmask=ips[2])],
        ),
        nat=PANNATConfig(rules=[PANNATRule(name="disabled-nat", source_path="synthetic", scope=vsys, disabled="yes",
            from_zones=["Untrust"], destination=["8.8.8.8"], destination_translation=PANDestinationTranslation(
                translated_address="loopback-object", translated_port="443")),
            PANNATRule(name="active-nat", source_path="synthetic", scope=vsys, disabled="no",
            from_zones=["Untrust"], destination=["8.8.8.8"], destination_translation=PANDestinationTranslation(
                translated_address="1.1.1.1", translated_port="22"))]),
    )
    relationships = PANRelationshipResult(None, None, interface_topology=tuple(
        PANInterfaceTopologyEntry(interface=name, scope=pan_scope_identity(device), imported_vsys=("vsys1",),
                                  zones=("Untrust" if index == 0 else "VPN",), ipv4_addresses=(ips[index],),
                                  management_profile="mgmt")
        for index, name in enumerate(names)))
    rows = {row["interface"]: row for row in find_paloalto_exposure(config, relationships)}
    assert rows[names[0]]["severity"] == "critical"
    assert rows[names[1]]["severity"] == "critical"
    assert "HTTPS (4443)" in rows[names[1]]["display_protocols"]
    assert "Candidate inbound allow: inbound" in rows[names[1]]["note"]
    assert rows[names[1]]["targets"] == []
    assert rows[names[2]]["severity"] == "warn"
    assert "HTTPS (443)" in rows[names[2]]["display_protocols"]
    assert "Disabled DNAT: disabled-nat" in rows[names[2]]["note"]
    assert "foreign" not in rows[names[2]]["note"]
    assert rows[names[2]]["targets"] == []
    assert rows[names[3]]["severity"] == "critical"
    assert "Candidate admin DNAT: active-nat" in rows[names[3]]["note"]
    assert rows[names[3]]["targets"] == []
    config.firewall.security_rules[0].disabled = "yes"
    rows = {row["interface"]: row for row in find_paloalto_exposure(config, relationships)}
    assert rows[names[1]]["severity"] == "warn"
    assert "Candidate inbound allow" not in rows[names[1]]["note"]
