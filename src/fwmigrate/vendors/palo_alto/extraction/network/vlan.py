"""PAN-OS VLAN extraction."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from fwmigrate.vendors.palo_alto.model.network.vlan import PANVLAN

from ..common import build_named_model, entry_list_capture, non_empty_text, optional_value
from ..context import PANWalkContext
from ..registry import PANSectionSpec


def extract_vlan(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANVLAN:
    item = build_named_model(PANVLAN, element, path, context, source_order, spec)
    vi_node = element.find("virtual-interface")
    if vi_node is not None:
        item.virtual_interface = optional_value(vi_node, "interface") or non_empty_text(vi_node)
        item.explicit_fields.add("virtual_interface")
    mac_node = element.find("mac")
    if mac_node is not None:
        item.mac = entry_list_capture(mac_node)
        item.explicit_fields.add("mac")
    return item
