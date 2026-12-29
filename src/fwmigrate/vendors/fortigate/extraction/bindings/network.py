"""Explicit extraction ownership for the network domain."""

from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.binding import (
    ExtractionBinding,
    TypedSourceSpec,
)
from fwmigrate.vendors.fortigate.extraction.network.dhcp import (
    extract_dhcp6_servers,
    extract_dhcp_servers,
)
from fwmigrate.vendors.fortigate.extraction.network.fortiextender import (
    extract_fortiextenders,
)
from fwmigrate.vendors.fortigate.extraction.network.interface import extract_interfaces
from fwmigrate.vendors.fortigate.extraction.network.ipam import extract_ipam_settings
from fwmigrate.vendors.fortigate.extraction.network.sdn import extract_sdn_proxies
from fwmigrate.vendors.fortigate.extraction.network.sdwan import extract_sdwan_settings
from fwmigrate.vendors.fortigate.extraction.network.traffic_shaping import (
    extract_per_ip_shapers,
    extract_shaping_policies,
    extract_shaping_profiles,
    extract_traffic_classes,
    extract_traffic_shapers,
)
from fwmigrate.vendors.fortigate.extraction.network.zone import extract_zones

BINDINGS = (
    ExtractionBinding(
        binding_id="network.interfaces",
        order=0,
        domain="network",
        handler=extract_interfaces,
        projections=(
            TypedSourceSpec("system interface", ("network", "interfaces"), inventory_order=7),
            TypedSourceSpec(
                "system interface secondaryip",
                ("network", "interfaces"),
                nested_fields=("secondary_ips",),
                parent_fields=("name",),
                object_field="id",
                inventory_order=67,
            ),
            TypedSourceSpec(
                "system interface ipv6",
                ("network", "interfaces"),
                nested_fields=("ipv6",),
                parent_fields=("name",),
                object_field=None,
                inventory_order=68,
            ),
        ),
    ),
    ExtractionBinding(
        binding_id="network.zones",
        order=2,
        domain="network",
        handler=extract_zones,
        projections=(
            TypedSourceSpec("system zone", ("network", "zones"), inventory_order=69),
            TypedSourceSpec(
                "system zone tagging",
                ("network", "zones"),
                nested_fields=("tagging",),
                parent_fields=("name",),
                inventory_order=70,
            ),
        ),
    ),
    ExtractionBinding(
        binding_id="network.per_ip_shapers",
        order=17,
        domain="network",
        handler=extract_per_ip_shapers,
        projections=(
            TypedSourceSpec("firewall shaper per-ip-shaper", ("network", "per_ip_shapers"), inventory_order=122),
        ),
    ),
    ExtractionBinding(
        binding_id="network.shaping_policies",
        order=18,
        domain="network",
        handler=extract_shaping_policies,
        projections=(
            TypedSourceSpec(
                "firewall shaping-policy",
                ("network", "shaping_policies"),
                object_field="policy_id",
                inventory_order=104,
            ),
        ),
    ),
    ExtractionBinding(
        binding_id="network.shaping_profiles",
        order=19,
        domain="network",
        handler=extract_shaping_profiles,
        projections=(
            TypedSourceSpec("firewall shaping-profile", ("network", "shaping_profiles"), inventory_order=123),
            TypedSourceSpec(
                "firewall shaping-profile shaping-entries",
                ("network", "shaping_profiles"),
                nested_fields=("shaping_entries",),
                parent_fields=("name",),
                object_field="id",
                inventory_order=124,
            ),
        ),
    ),
    ExtractionBinding(
        binding_id="network.traffic_classes",
        order=20,
        domain="network",
        handler=extract_traffic_classes,
        projections=(
            TypedSourceSpec(
                "firewall traffic-class", ("network", "traffic_classes"), object_field="class_id", inventory_order=125
            ),
        ),
    ),
    ExtractionBinding(
        binding_id="network.dhcp_servers",
        order=22,
        domain="network",
        handler=extract_dhcp_servers,
        projections=(
            TypedSourceSpec(
                "system dhcp server",
                ("network", "dhcp_servers"),
                object_field="id",
                filter_field="address_family",
                filter_value="ipv4",
                inventory_order=132,
            ),
            TypedSourceSpec(
                "system dhcp server ip-range",
                ("network", "dhcp_servers"),
                nested_fields=("ip_ranges",),
                parent_fields=("id",),
                object_field="id",
                filter_field="address_family",
                filter_value="ipv4",
                inventory_order=133,
            ),
            TypedSourceSpec(
                "system dhcp server exclude-range",
                ("network", "dhcp_servers"),
                nested_fields=("exclude_ranges",),
                parent_fields=("id",),
                object_field="id",
                filter_field="address_family",
                filter_value="ipv4",
                inventory_order=134,
            ),
            TypedSourceSpec(
                "system dhcp server reserved-address",
                ("network", "dhcp_servers"),
                nested_fields=("reserved_addresses",),
                parent_fields=("id",),
                object_field="id",
                filter_field="address_family",
                filter_value="ipv4",
                inventory_order=135,
            ),
        ),
    ),
    ExtractionBinding(
        binding_id="network.sdn_proxies",
        order=33,
        domain="network",
        handler=extract_sdn_proxies,
        projections=(TypedSourceSpec("system sdn-proxy", ("network", "sdn_proxies"), inventory_order=61),),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="network.dhcp6_servers",
        order=51,
        domain="network",
        handler=extract_dhcp6_servers,
        projections=(
            TypedSourceSpec(
                "system dhcp6 server",
                ("network", "dhcp_servers"),
                object_field="id",
                filter_field="address_family",
                filter_value="ipv6",
                inventory_order=43,
            ),
            TypedSourceSpec(
                "system dhcp6 server ip-range",
                ("network", "dhcp_servers"),
                nested_fields=("ip_ranges",),
                parent_fields=("id",),
                object_field="id",
                filter_field="address_family",
                filter_value="ipv6",
                inventory_order=44,
            ),
            TypedSourceSpec(
                "system dhcp6 server prefix-range",
                ("network", "dhcp_servers"),
                nested_fields=("prefix_ranges",),
                parent_fields=("id",),
                object_field="id",
                filter_field="address_family",
                filter_value="ipv6",
                inventory_order=45,
            ),
            TypedSourceSpec(
                "system dhcp6 server options",
                ("network", "dhcp_servers"),
                nested_fields=("options",),
                parent_fields=("id",),
                object_field="id",
                filter_field="address_family",
                filter_value="ipv6",
                inventory_order=46,
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="network.ipam_settings",
        order=69,
        domain="network",
        handler=extract_ipam_settings,
        projections=(
            TypedSourceSpec("system ipam", ("network", "ipam_settings"), object_field=None, inventory_order=225),
            TypedSourceSpec(
                "system ipam pools", ("network", "ipam_settings"), nested_fields=("pools",), inventory_order=226
            ),
            TypedSourceSpec(
                "system ipam pools exclude",
                ("network", "ipam_settings"),
                nested_fields=("pools", "exclusions"),
                parent_fields=("", "name"),
                object_field="id",
                inventory_order=227,
            ),
            TypedSourceSpec(
                "system ipam rules", ("network", "ipam_settings"), nested_fields=("rules",), inventory_order=228
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="network.fortiextenders",
        order=70,
        domain="network",
        handler=extract_fortiextenders,
        projections=(
            TypedSourceSpec("extender-controller extender", ("network", "fortiextenders"), inventory_order=229),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="network.traffic_shapers",
        order=74,
        domain="network",
        handler=extract_traffic_shapers,
        projections=(
            TypedSourceSpec("firewall shaper traffic-shaper", ("network", "traffic_shapers"), inventory_order=233),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="network.sdwan_settings",
        order=130,
        domain="network",
        handler=extract_sdwan_settings,
        projections=(
            TypedSourceSpec("system sdwan", ("network", "sdwan_settings"), object_field=None, inventory_order=136),
            TypedSourceSpec(
                "system sdwan zone", ("network", "sdwan_settings"), nested_fields=("zones",), inventory_order=137
            ),
            TypedSourceSpec(
                "system sdwan members",
                ("network", "sdwan_settings"),
                nested_fields=("members",),
                object_field="seq_num",
                inventory_order=138,
            ),
            TypedSourceSpec(
                "system sdwan health-check",
                ("network", "sdwan_settings"),
                nested_fields=("health_checks",),
                inventory_order=139,
            ),
            TypedSourceSpec(
                "system sdwan health-check sla",
                ("network", "sdwan_settings"),
                nested_fields=("health_checks", "sla"),
                parent_fields=(None, "name"),
                object_field="id",
                inventory_order=140,
            ),
            TypedSourceSpec(
                "system sdwan service sla",
                ("network", "sdwan_settings"),
                nested_fields=("services", "sla"),
                parent_fields=("", "id"),
                object_field="health_check",
                inventory_order=141,
            ),
            TypedSourceSpec(
                "system sdwan service",
                ("network", "sdwan_settings"),
                nested_fields=("services",),
                object_field="id",
                inventory_order=142,
            ),
            TypedSourceSpec(
                "system virtual-wan-link", ("network", "virtual_wan_links"), object_field=None, inventory_order=143
            ),
            TypedSourceSpec(
                "system virtual-wan-link members",
                ("network", "virtual_wan_links"),
                nested_fields=("members",),
                object_field="seq_num",
                inventory_order=144,
            ),
            TypedSourceSpec(
                "system virtual-wan-link health-check",
                ("network", "virtual_wan_links"),
                nested_fields=("health_checks",),
                inventory_order=145,
            ),
            TypedSourceSpec(
                "system virtual-wan-link health-check sla",
                ("network", "virtual_wan_links"),
                nested_fields=("health_checks", "sla"),
                parent_fields=(None, "name"),
                object_field="id",
                inventory_order=146,
            ),
            TypedSourceSpec(
                "system virtual-wan-link service sla",
                ("network", "virtual_wan_links"),
                nested_fields=("services", "sla"),
                parent_fields=("", "id"),
                object_field="health_check",
                inventory_order=147,
            ),
            TypedSourceSpec(
                "system virtual-wan-link service",
                ("network", "virtual_wan_links"),
                nested_fields=("services",),
                object_field="id",
                inventory_order=148,
            ),
        ),
    ),
)
