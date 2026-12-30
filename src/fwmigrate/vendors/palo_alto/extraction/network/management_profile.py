"""PAN-OS interface management profile extraction."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from fwmigrate.vendors.palo_alto.model.network.management_profile import (
    MANAGEMENT_PROTOCOLS,
    PANInterfaceManagementProfile,
)

from ...sanitization import sanitize_panos_attributes
from ..common import common_source_kwargs, raw_extra, source_fields, structured_xml_capture, value
from ..context import PANWalkContext
from ..registry import PANSectionSpec


def extract_management_profile(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANInterfaceManagementProfile:
    extra, explicit = source_fields(element, spec)
    protocols = {name: value(element, name) for name in MANAGEMENT_PROTOCOLS if element.find(name) is not None}
    explicit.difference_update(MANAGEMENT_PROTOCOLS)
    for name in (*MANAGEMENT_PROTOCOLS, "permitted-ip"):
        nodes = element.findall(name)
        if len(nodes) > 1 or (name != "permitted-ip" and any(list(node) or node.attrib for node in nodes)):
            extra[name] = [structured_xml_capture(node) for node in nodes]
    permitted = element.find("permitted-ip")
    permitted_ips = None
    if permitted is not None:
        permitted_ips = [entry.get("name") or "" for entry in permitted.findall("entry")]
        unknown = raw_extra(permitted, {"entry"})
        if unknown or any(list(entry) or set(entry.attrib) != {"name"} for entry in permitted):
            extra["permitted-ip"] = structured_xml_capture(permitted)
    if protocols:
        explicit.add("protocols")
    return PANInterfaceManagementProfile(
        **common_source_kwargs(element, path, context, source_order),
        protocols=protocols,
        permitted_ips=permitted_ips,
        raw_extra=sanitize_panos_attributes(extra),
        explicit_fields=explicit,
    )
