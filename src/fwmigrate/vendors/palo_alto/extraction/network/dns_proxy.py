"""PAN-OS DNS proxy extraction."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from fwmigrate.vendors.palo_alto.model.network.profiles import PANDNSProxy

from ..common import extract_structured, optional_value
from ..context import PANWalkContext
from ..registry import PANSectionSpec


def extract_dns_proxy(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANDNSProxy:
    item = extract_structured(
        PANDNSProxy,
        dict_fields={"cache": "cache", "tcp-queries": "tcp_queries"},
        entry_list_fields={"domain-servers": "domain_servers"},
    )(element, path, context, source_order, spec)
    default_node = element.find("default")
    if default_node is not None:
        item.default_primary = optional_value(default_node, "primary")
        item.default_secondary = optional_value(default_node, "secondary")
        if item.default_primary is not None:
            item.explicit_fields.add("default_primary")
        if item.default_secondary is not None:
            item.explicit_fields.add("default_secondary")
    return item
