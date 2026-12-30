"""PAN-OS address and address-group extraction."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from fwmigrate.vendors.palo_alto.model.objects.address import PANAddress, PANAddressGroup

from ..common import common_source_kwargs, raw_extra, source_fields, value, values
from ..context import PANWalkContext
from ..registry import PANSectionSpec


def extract_address(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> object | None:
    common = common_source_kwargs(element, path, context, source_order)
    if spec.section_id == "address":
        extra, explicit = source_fields(element, spec)
        return PANAddress(
            **common,
            ip_netmask=value(element, "ip-netmask"),
            ip_range=value(element, "ip-range"),
            ip_wildcard=value(element, "ip-wildcard"),
            fqdn=value(element, "fqdn"),
            description=value(element, "description"),
            tags=values(element, "tag"),
            raw_extra=extra,
            explicit_fields=explicit,
        )
    if spec.section_id == "address_group":
        extra, explicit = source_fields(element, spec)
        for child_name, handled in (("static", {"member"}), ("dynamic", {"filter"})):
            child = element.find(child_name)
            child_extra = raw_extra(child, handled) if child is not None else {}
            if child_extra:
                extra.setdefault("nested", {})[child_name] = child_extra
        dynamic = element.find("dynamic")
        return PANAddressGroup(
            **common,
            static_members=values(element, "static"),
            dynamic_filter=value(dynamic, "filter"),
            description=value(element, "description"),
            tags=values(element, "tag"),
            raw_extra=extra,
            explicit_fields=explicit,
        )
    return None
