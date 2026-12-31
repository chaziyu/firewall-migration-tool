"""FortiGate objects section declarations."""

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
from fwmigrate.vendors.fortigate.model.objects.proxy_address import FGProxyAddress
from fwmigrate.vendors.fortigate.model.objects.schedule import (
    FGOneTimeSchedule,
    FGRecurringSchedule,
    FGScheduleGroup,
)
from fwmigrate.vendors.fortigate.model.objects.service import (
    FGService,
    FGServiceCategory,
    FGServiceGroup,
)
from fwmigrate.vendors.fortigate.model.objects.vendor_metadata import (
    FGFirewallRegion,
    FGVendorMAC,
)

from ..schema import SectionSpec, field_shapes, register_section

register_section(
    SectionSpec(
        path="firewall address6-template",
        cli_overrides=field_shapes(
            scalars=(
                "fabric-object",
                "ip6",
            ),
            integers=("subnet-segment-count",),
        ),
        destination=("objects", "address_templates_ipv6"),
        inventory_order=53,
        handler=extract_address6_templates,
        order=(28, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall address6-template subnet-segment",
        cli_overrides=field_shapes(
            scalars=(
                "exclusive",
                "name",
            ),
            integers=("bits",),
        ),
        destination=("objects", "address_templates_ipv6"),
        identity="id",
        inventory_order=54,
        nested_fields=("segments",),
        parent_fields=("name",),
        owner="firewall address6-template",
    )
)

register_section(
    SectionSpec(
        path="firewall address6-template subnet-segment values",
        cli_overrides=field_shapes(
            scalars=("value",),
        ),
        destination=("objects", "address_templates_ipv6"),
        inventory_order=55,
        nested_fields=("segments", "values"),
        parent_fields=("name", "id"),
        owner="firewall address6-template",
    )
)

register_section(
    SectionSpec(
        path="firewall region",
        cli_fields=("name",),
        cli_overrides=field_shapes(
            lists=("city",),
        ),
        destination=("objects", "firewall_regions"),
        identity="id",
        inventory_order=65,
        model=FGFirewallRegion,
        merge_repeated=True,
        order=(37, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall vendor-mac",
        cli_fields=(
            "mac-number",
            "name",
            "obsolete",
        ),
        destination=("objects", "vendor_macs"),
        identity="id",
        inventory_order=66,
        model=FGVendorMAC,
        merge_repeated=True,
        order=(38, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall address",
        cli_overrides=field_shapes(
            scalars=(
                "allow-routing",
                "associated-interface",
                "comment",
                "country",
                "end-ip",
                "fqdn",
                "interface",
                "obj-tag",
                "obj-type",
                "start-ip",
                "sub-type",
                "subnet",
                "tag-type",
                "type",
                "wildcard",
                "wildcard-fqdn",
            ),
            lists=("macaddr",),
            integers=(
                "cache-ttl",
                "color",
                "route-tag",
            ),
        ),
        destination=("objects", "addresses"),
        inventory_order=71,
        filter_field="address_family",
        filter_value="ipv4",
        handler=extract_addresses,
        order=(3, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall address6",
        cli_overrides=field_shapes(
            scalars=(
                "allow-routing",
                "associated-interface",
                "comment",
                "end-ip",
                "fqdn",
                "ip6",
                "start-ip",
                "type",
            ),
            integers=(
                "cache-ttl",
                "color",
                "route-tag",
            ),
        ),
        destination=("objects", "addresses"),
        inventory_order=72,
        filter_field="address_family",
        filter_value="ipv6",
        owner="firewall address",
    )
)

register_section(
    SectionSpec(
        path="firewall address tagging",
        cli_overrides=field_shapes(
            scalars=("category",),
            lists=("tags",),
        ),
        destination=("objects", "addresses"),
        inventory_order=73,
        nested_fields=("tagging",),
        parent_fields=("name",),
        filter_field="address_family",
        filter_value="ipv4",
        owner="firewall address",
    )
)

register_section(
    SectionSpec(
        path="firewall addrgrp",
        cli_overrides=field_shapes(
            scalars=(
                "allow-routing",
                "category",
                "comment",
                "exclude",
                "type",
            ),
            lists=(
                "exclude-member",
                "member",
            ),
            integers=("color",),
        ),
        destination=("objects", "address_groups"),
        inventory_order=74,
        filter_field="address_family",
        filter_value="ipv4",
        owner="firewall address",
    )
)

register_section(
    SectionSpec(
        path="firewall addrgrp6",
        cli_overrides=field_shapes(
            scalars=(
                "allow-routing",
                "category",
                "comment",
                "exclude",
                "type",
            ),
            lists=(
                "exclude-member",
                "member",
            ),
            integers=("color",),
        ),
        destination=("objects", "address_groups"),
        inventory_order=75,
        filter_field="address_family",
        filter_value="ipv6",
        owner="firewall address",
    )
)

register_section(
    SectionSpec(
        path="firewall addrgrp tagging",
        cli_overrides=field_shapes(
            scalars=("category",),
            lists=("tags",),
        ),
        destination=("objects", "address_groups"),
        inventory_order=76,
        nested_fields=("tagging",),
        parent_fields=("name",),
        filter_field="address_family",
        filter_value="ipv4",
        owner="firewall address",
    )
)

register_section(
    SectionSpec(
        path="firewall wildcard-fqdn custom",
        cli_overrides=field_shapes(
            scalars=(
                "comment",
                "wildcard-fqdn",
            ),
        ),
        destination=("objects", "wildcard_fqdns"),
        inventory_order=77,
        owner="firewall address",
    )
)

register_section(
    SectionSpec(
        path="firewall service category",
        cli_fields=("comment",),
        destination=("objects", "service_categories"),
        inventory_order=78,
        model=FGServiceCategory,
        merge_repeated=True,
        order=(4, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall service custom",
        cli_fields=(
            "category",
            "comment",
            "icmpcode",
            "icmptype",
            "protocol",
            "protocol-number",
            "proxy",
            "sctp-portrange",
            "tcp-portrange",
            "udp-portrange",
        ),
        cli_overrides=field_shapes(
            scalars=("session-ttl",),
        ),
        destination=("objects", "services"),
        inventory_order=79,
        model=FGService,
        merge_repeated=True,
        order=(4, 1),
    )
)

register_section(
    SectionSpec(
        path="firewall service group",
        cli_fields=(
            "comment",
            "member",
            "proxy",
        ),
        destination=("objects", "service_groups"),
        inventory_order=80,
        model=FGServiceGroup,
        merge_repeated=True,
        field_map={"member": "members"},
        order=(4, 2),
    )
)

register_section(
    SectionSpec(
        path="firewall schedule group",
        cli_fields=(
            "color",
            "fabric-object",
            "member",
        ),
        destination=("objects", "schedule_groups"),
        inventory_order=81,
        model=FGScheduleGroup,
        merge_repeated=True,
        field_map={"member": "members"},
        order=(5, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall schedule onetime",
        cli_fields=(
            "color",
            "end",
            "end-utc",
            "expiration-days",
            "fabric-object",
            "start",
            "start-utc",
        ),
        destination=("objects", "one_time_schedules"),
        inventory_order=82,
        model=FGOneTimeSchedule,
        merge_repeated=True,
        order=(5, 1),
    )
)

register_section(
    SectionSpec(
        path="firewall schedule recurring",
        cli_fields=(
            "color",
            "day",
            "end",
            "fabric-object",
            "start",
        ),
        destination=("objects", "recurring_schedules"),
        inventory_order=83,
        model=FGRecurringSchedule,
        merge_repeated=True,
        field_map={"day": "days"},
        order=(5, 2),
    )
)

register_section(
    SectionSpec(
        path="firewall internet-service-name",
        cli_overrides=field_shapes(
            integers=("internet-service-id",),
        ),
        destination=("objects", "internet_service_names"),
        inventory_order=92,
        handler=extract_internet_service_names,
        order=(10, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall internet-service-custom",
        cli_overrides=field_shapes(
            scalars=("comment",),
            integers=(
                "id",
                "reputation",
            ),
        ),
        destination=("objects", "custom_internet_services"),
        inventory_order=93,
        owner="firewall internet-service-name",
    )
)

register_section(
    SectionSpec(
        path="firewall internet-service-custom entry",
        cli_overrides=field_shapes(
            scalars=("addr-mode",),
            lists=(
                "dst",
                "dst6",
            ),
            integers=("protocol",),
        ),
        destination=("objects", "custom_internet_services"),
        identity="id",
        inventory_order=94,
        nested_fields=("entries",),
        parent_fields=("name",),
        owner="firewall internet-service-name",
    )
)

register_section(
    SectionSpec(
        path="firewall internet-service-custom entry port-range",
        cli_overrides=field_shapes(
            integers=(
                "end-port",
                "start-port",
            ),
        ),
        destination=("objects", "custom_internet_services"),
        identity="id",
        inventory_order=95,
        nested_fields=("entries", "port_ranges"),
        parent_fields=("name", "id"),
        owner="firewall internet-service-name",
    )
)

register_section(
    SectionSpec(
        path="system external-resource",
        cli_overrides=field_shapes(
            scalars=(
                "comments",
                "resource",
                "type",
            ),
            integers=("refresh-rate",),
        ),
        destination=("objects", "external_resources"),
        inventory_order=178,
        handler=extract_external_resources,
        order=(136, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall multicast-address",
        cli_overrides=field_shapes(
            scalars=(
                "end-ip",
                "start-ip",
                "visibility",
            ),
        ),
        destination=("objects", "multicast_addresses"),
        inventory_order=221,
        filter_field="family",
        filter_value="ipv4",
        handler=extract_multicast_addresses,
        order=(14, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall multicast-address6",
        cli_overrides=field_shapes(
            scalars=(
                "ip6",
                "visibility",
            ),
        ),
        destination=("objects", "multicast_addresses"),
        inventory_order=222,
        filter_field="family",
        filter_value="ipv6",
        owner="firewall multicast-address",
    )
)

register_section(
    SectionSpec(
        path="firewall proxy-address",
        cli_fields=(
            "host-regex",
            "type",
        ),
        destination=("objects", "proxy_addresses"),
        inventory_order=231,
        model=FGProxyAddress,
        merge_repeated=True,
        order=(72, 0),
    )
)
