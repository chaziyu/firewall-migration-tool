"""Authoritative supported scope capabilities for FortiGate -> PAN-OS 11.1."""

from __future__ import annotations

from ..contracts import ConversionCapability

FULL = frozenset({"full"})
FULL_OBJ = frozenset({"full", "objects"})
FULL_ADDR = frozenset({"full", "addresses", "objects"})
FULL_SVC = frozenset({"full", "services", "objects"})

CAPABILITIES: tuple[ConversionCapability, ...] = (
    ConversionCapability(
        family="addresses",
        display_name="Addresses & Address Groups",
        source_selector="addresses",
        eligibility="IPv4/IPv6 subnet, range, FQDN addresses and groups",
        required_mappings=(),
        handler="planning.addresses",
        dependencies=(),
        cache_boundary="object",
        scopes=FULL_ADDR,
    ),
    ConversionCapability(
        family="services",
        display_name="Services & Service Groups",
        source_selector="services",
        eligibility="TCP/UDP/ICMP/SCTP custom services and groups",
        required_mappings=("service_names",),
        handler="planning.services",
        dependencies=(),
        cache_boundary="object",
        scopes=FULL_SVC,
    ),
    ConversionCapability(
        family="schedules",
        display_name="Schedules",
        source_selector="schedules",
        eligibility="One-time and recurring schedules",
        required_mappings=(),
        handler="planning.schedules",
        dependencies=(),
        cache_boundary="object",
        scopes=FULL_OBJ,
    ),
    ConversionCapability(
        family="interfaces",
        display_name="Interfaces",
        source_selector="interfaces",
        eligibility="Interfaces mapped to explicit PAN-OS target interfaces/zones",
        required_mappings=("target_interface", "target_zone"),
        handler="planning.interfaces",
        dependencies=(),
        cache_boundary="family",
        scopes=FULL,
        global_mapping_keys=("target_vsys", "virtual_router"),
    ),
    ConversionCapability(
        family="zones",
        display_name="Zones",
        source_selector="zones",
        eligibility="FortiGate zones mapped to PAN-OS zones",
        required_mappings=("target_zone",),
        handler="planning.interfaces",
        dependencies=("interfaces",),
        cache_boundary="family",
        scopes=FULL,
        global_mapping_keys=("target_vsys",),
    ),
    ConversionCapability(
        family="routing",
        display_name="Static Routes",
        source_selector="static_routes",
        eligibility="Static routes referencing mapped interfaces and virtual router",
        required_mappings=("virtual_router",),
        handler="planning.routing",
        dependencies=("interfaces",),
        cache_boundary="atomic_group",
        scopes=FULL,
        global_mapping_keys=("virtual_router",),
    ),
    ConversionCapability(
        family="nat",
        display_name="NAT / VIP / IP Pools",
        source_selector="vips",
        eligibility="DNAT VIPs, Central SNAT, and IP pools preserving precedence",
        required_mappings=("target_zone", "external_zone"),
        handler="planning.nat",
        dependencies=("addresses", "services", "interfaces", "zones"),
        cache_boundary="atomic_group",
        scopes=FULL,
    ),
    ConversionCapability(
        family="policies",
        display_name="Security Policies",
        source_selector="policies",
        eligibility="Ordered IPv4/IPv6 firewall policies within mapped scope",
        required_mappings=("target_zone", "target_vsys"),
        handler="planning.policies",
        dependencies=("addresses", "services", "schedules", "interfaces", "zones", "nat"),
        cache_boundary="atomic_group",
        scopes=FULL,
    ),
    ConversionCapability(
        family="vpn",
        display_name="IPsec VPN",
        source_selector="phase1_interfaces",
        eligibility="Supported route-based IPsec phase1/phase2 tunnels",
        required_mappings=("target_interface", "target_zone"),
        handler="planning.vpn",
        dependencies=("interfaces", "zones", "routing"),
        cache_boundary="atomic_group",
        scopes=FULL,
    ),
    ConversionCapability(
        family="dhcp",
        display_name="DHCP Servers",
        source_selector="dhcp_servers",
        eligibility="Supported DHCP servers on mapped interfaces",
        required_mappings=("target_interface",),
        handler="planning.dhcp",
        dependencies=("interfaces",),
        cache_boundary="family",
        scopes=FULL,
    ),
)

__all__ = ["CAPABILITIES"]
