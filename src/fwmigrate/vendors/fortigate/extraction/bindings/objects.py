"""Explicit extraction ownership for the objects domain."""

from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.binding import (
    ExtractionBinding,
    TypedSourceSpec,
)
from fwmigrate.vendors.fortigate.extraction.objects.address import extract_addresses
from fwmigrate.vendors.fortigate.extraction.objects.address_template import (
    extract_address6_templates,
)
from fwmigrate.vendors.fortigate.extraction.objects.external_resource import (
    extract_external_resources,
)
from fwmigrate.vendors.fortigate.extraction.objects.internet_service import (
    extract_internet_service_names,
)
from fwmigrate.vendors.fortigate.extraction.objects.multicast import (
    extract_multicast_addresses,
)
from fwmigrate.vendors.fortigate.extraction.objects.proxy_address import (
    extract_proxy_addresses,
)
from fwmigrate.vendors.fortigate.extraction.objects.schedule import extract_schedules
from fwmigrate.vendors.fortigate.extraction.objects.service import extract_services
from fwmigrate.vendors.fortigate.extraction.objects.vendor_metadata import (
    extract_firewall_regions,
    extract_vendor_macs,
)

BINDINGS = (
    ExtractionBinding(
        binding_id="objects.addresses",
        order=3,
        domain="objects",
        handler=extract_addresses,
        projections=(
            TypedSourceSpec(
                "firewall address",
                ("objects", "addresses"),
                filter_field="address_family",
                filter_value="ipv4",
                inventory_order=71,
            ),
            TypedSourceSpec(
                "firewall address6",
                ("objects", "addresses"),
                filter_field="address_family",
                filter_value="ipv6",
                inventory_order=72,
            ),
            TypedSourceSpec(
                "firewall address tagging",
                ("objects", "addresses"),
                nested_fields=("tagging",),
                parent_fields=("name",),
                filter_field="address_family",
                filter_value="ipv4",
                inventory_order=73,
            ),
            TypedSourceSpec(
                "firewall addrgrp",
                ("objects", "address_groups"),
                filter_field="address_family",
                filter_value="ipv4",
                inventory_order=74,
            ),
            TypedSourceSpec(
                "firewall addrgrp6",
                ("objects", "address_groups"),
                filter_field="address_family",
                filter_value="ipv6",
                inventory_order=75,
            ),
            TypedSourceSpec(
                "firewall addrgrp tagging",
                ("objects", "address_groups"),
                nested_fields=("tagging",),
                parent_fields=("name",),
                filter_field="address_family",
                filter_value="ipv4",
                inventory_order=76,
            ),
            TypedSourceSpec("firewall wildcard-fqdn custom", ("objects", "wildcard_fqdns"), inventory_order=77),
        ),
    ),
    ExtractionBinding(
        binding_id="objects.services",
        order=4,
        domain="objects",
        handler=extract_services,
        projections=(
            TypedSourceSpec("firewall service category", ("objects", "service_categories"), inventory_order=78),
            TypedSourceSpec("firewall service custom", ("objects", "services"), inventory_order=79),
            TypedSourceSpec("firewall service group", ("objects", "service_groups"), inventory_order=80),
        ),
    ),
    ExtractionBinding(
        binding_id="objects.schedules",
        order=5,
        domain="objects",
        handler=extract_schedules,
        projections=(
            TypedSourceSpec("firewall schedule group", ("objects", "schedule_groups"), inventory_order=81),
            TypedSourceSpec("firewall schedule onetime", ("objects", "one_time_schedules"), inventory_order=82),
            TypedSourceSpec("firewall schedule recurring", ("objects", "recurring_schedules"), inventory_order=83),
        ),
    ),
    ExtractionBinding(
        binding_id="objects.internet_service_names",
        order=10,
        domain="objects",
        handler=extract_internet_service_names,
        projections=(
            TypedSourceSpec(
                "firewall internet-service-name", ("objects", "internet_service_names"), inventory_order=92
            ),
            TypedSourceSpec(
                "firewall internet-service-custom", ("objects", "custom_internet_services"), inventory_order=93
            ),
            TypedSourceSpec(
                "firewall internet-service-custom entry",
                ("objects", "custom_internet_services"),
                nested_fields=("entries",),
                parent_fields=("name",),
                object_field="id",
                inventory_order=94,
            ),
            TypedSourceSpec(
                "firewall internet-service-custom entry port-range",
                ("objects", "custom_internet_services"),
                nested_fields=("entries", "port_ranges"),
                parent_fields=("name", "id"),
                object_field="id",
                inventory_order=95,
            ),
        ),
    ),
    ExtractionBinding(
        binding_id="objects.multicast_addresses",
        order=14,
        domain="objects",
        handler=extract_multicast_addresses,
        projections=(
            TypedSourceSpec(
                "firewall multicast-address",
                ("objects", "multicast_addresses"),
                filter_field="family",
                filter_value="ipv4",
                inventory_order=221,
            ),
            TypedSourceSpec(
                "firewall multicast-address6",
                ("objects", "multicast_addresses"),
                filter_field="family",
                filter_value="ipv6",
                inventory_order=222,
            ),
        ),
    ),
    ExtractionBinding(
        binding_id="objects.address6_templates",
        order=28,
        domain="objects",
        handler=extract_address6_templates,
        projections=(
            TypedSourceSpec("firewall address6-template", ("objects", "address_templates_ipv6"), inventory_order=53),
            TypedSourceSpec(
                "firewall address6-template subnet-segment",
                ("objects", "address_templates_ipv6"),
                nested_fields=("segments",),
                parent_fields=("name",),
                object_field="id",
                inventory_order=54,
            ),
            TypedSourceSpec(
                "firewall address6-template subnet-segment values",
                ("objects", "address_templates_ipv6"),
                nested_fields=("segments", "values"),
                parent_fields=("name", "id"),
                inventory_order=55,
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="objects.firewall_regions",
        order=37,
        domain="objects",
        handler=extract_firewall_regions,
        projections=(
            TypedSourceSpec("firewall region", ("objects", "firewall_regions"), object_field="id", inventory_order=65),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="objects.vendor_macs",
        order=38,
        domain="objects",
        handler=extract_vendor_macs,
        projections=(
            TypedSourceSpec("firewall vendor-mac", ("objects", "vendor_macs"), object_field="id", inventory_order=66),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="objects.proxy_addresses",
        order=72,
        domain="objects",
        handler=extract_proxy_addresses,
        projections=(TypedSourceSpec("firewall proxy-address", ("objects", "proxy_addresses"), inventory_order=231),),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="objects.external_resources",
        order=136,
        domain="objects",
        handler=extract_external_resources,
        projections=(
            TypedSourceSpec("system external-resource", ("objects", "external_resources"), inventory_order=178),
        ),
    ),
)
