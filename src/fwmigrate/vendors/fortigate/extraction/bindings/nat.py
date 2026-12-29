"""Explicit extraction ownership for the nat domain."""

from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.binding import (
    ExtractionBinding,
    TypedSourceSpec,
)
from fwmigrate.vendors.fortigate.extraction.nat.central_snat import extract_central_snat
from fwmigrate.vendors.fortigate.extraction.nat.ip_pool import extract_ip_pools
from fwmigrate.vendors.fortigate.extraction.nat.vip import (
    extract_ldb_monitors,
    extract_vips,
)

BINDINGS = (
    ExtractionBinding(
        binding_id="nat.ip_pools",
        order=6,
        domain="nat",
        handler=extract_ip_pools,
        projections=(
            TypedSourceSpec(
                "firewall ippool",
                ("nat", "ip_pools"),
                filter_field="address_family",
                filter_value="ipv4",
                inventory_order=84,
            ),
            TypedSourceSpec(
                "firewall ippool6",
                ("nat", "ip_pools"),
                filter_field="address_family",
                filter_value="ipv6",
                inventory_order=85,
            ),
        ),
    ),
    ExtractionBinding(
        binding_id="nat.central_snat",
        order=7,
        domain="nat",
        handler=extract_central_snat,
        projections=(
            TypedSourceSpec(
                "firewall central-snat-map", ("nat", "central_snat_rules"), object_field="policy_id", inventory_order=6
            ),
        ),
    ),
    ExtractionBinding(
        binding_id="nat.vips",
        order=8,
        domain="nat",
        handler=extract_vips,
        projections=(
            TypedSourceSpec(
                "firewall vip", ("nat", "vips"), filter_field="address_family", filter_value="ipv4", inventory_order=86
            ),
            TypedSourceSpec(
                "firewall vip6", ("nat", "vips"), filter_field="address_family", filter_value="ipv6", inventory_order=87
            ),
            TypedSourceSpec(
                "firewall vip realservers",
                ("nat", "vips"),
                nested_fields=("realservers",),
                parent_fields=("name",),
                object_field="id",
                filter_field="address_family",
                filter_value="ipv4",
                inventory_order=88,
            ),
            TypedSourceSpec(
                "firewall vipgrp",
                ("nat", "vip_groups"),
                filter_field="address_family",
                filter_value="ipv4",
                inventory_order=89,
            ),
            TypedSourceSpec(
                "firewall vipgrp6",
                ("nat", "vip_groups"),
                filter_field="address_family",
                filter_value="ipv6",
                inventory_order=90,
            ),
        ),
    ),
    ExtractionBinding(
        binding_id="nat.ldb_monitors",
        order=75,
        domain="nat",
        handler=extract_ldb_monitors,
        projections=(TypedSourceSpec("firewall ldb-monitor", ("nat", "ldb_monitors"), inventory_order=234),),
        extended=True,
    ),
)
