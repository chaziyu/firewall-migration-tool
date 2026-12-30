"""Shared FortiGate address object reporting projections."""

from __future__ import annotations

from collections import defaultdict

from fwmigrate.source_reporting.address_presentation import project_address

from ..address_semantics import classify_address
from ..security.extraction import sanitize_source_attributes


def address_report_records(addresses, version=None):
    """Stream the canonical address value, classification and occurrence identity."""
    occurrences = defaultdict(int)
    for item in addresses:
        section = "firewall address6" if item.address_family == "ipv6" else "firewall address"
        key = (item.vdom, section, item.name)
        occurrence = occurrences[key]
        occurrences[key] += 1
        metadata = project_address(
            vendor="fortigate",
            identity=("fortigate", item.vdom, section, item.address_family, item.name, occurrence),
            name=item.name,
            scope_id=item.vdom,
            source_section=section,
            source_path=None,
            source_type=item.type,
            configured_family=item.address_family,
            semantics=classify_address(item, fortios_version=version),
            selector_interface=item.interface,
            associated_interface=item.associated_interface,
        )
        # Only supply a semantic default in the displayed value. The source
        # selector and explicit field set remain unchanged.
        value = address_value(item)
        if (
            item.subnet is None
            and metadata["source_value"] is None
            and metadata["effective_vendor_type"] == "ipmask"
            and metadata["normalized_value"] == "0.0.0.0/0"
            and metadata["definition_status"] == "valid"
        ):
            value = metadata["normalized_value"]
        yield item, value, metadata


def address_value(item):
    selectors = {
        "geography": ("country",),
        "dynamic": (
            "sub-type", "sdn", "sdn-addr-type", "sdn-tag", "filter", "clearpass-spt",
            "fsso-group", "obj-type", "obj-id", "obj-tag", "tag-type", "tag-detection-level",
            "hw-model", "hw-vendor", "os", "sw-version", "organization", "tenant",
            "epg-name", "policy-group", "node-ip-only",
        ),
        "interface-subnet": ("interface", "subnet-name"),
        "mac": ("macaddr",),
        "route-tag": ("route-tag",),
    }
    if item.type in selectors:
        raw = sanitize_source_attributes(item.raw_extra, preserve_keys=True)
        configured = [
            f"{key}={raw[key]}"
            for key in selectors[item.type]
            if key in raw and raw[key] not in (None, "", [], {})
        ]
        return "; ".join(configured) if configured else f"Unknown: {item.type} selector not explicitly configured"
    values = {
        key: value
        for key, value in (
            ("subnet", item.subnet),
            ("ip6", item.ip6),
            (
                "iprange",
                f"{item.start_ip or '?'}-{item.end_ip or '?'}"
                if item.start_ip is not None or item.end_ip is not None
                else None,
            ),
            ("fqdn", item.fqdn),
            ("wildcard", item.wildcard),
            ("wildcard-fqdn", item.wildcard_fqdn),
        )
        if value is not None
    }
    # FortiOS explicitly selects the representation with type. No default type
    # is supplied for absent source fields.
    selected = {
        "ipmask": "subnet",
        "ipprefix": "ip6",
        "iprange": "iprange",
        "fqdn": "fqdn",
        "wildcard": "wildcard",
    }.get(item.type)
    if item.type is not None and selected is None:
        return f"Unsupported address type: {item.type}"
    if selected in values:
        return values[selected]
    if selected is not None:
        return f"Unknown: {item.type} selector not explicitly configured"
    if len(values) == 1:
        return next(iter(values.values()))
    if len(values) > 1:
        return "Ambiguous: " + "; ".join(f"{key}={value}" for key, value in values.items())
    return None
