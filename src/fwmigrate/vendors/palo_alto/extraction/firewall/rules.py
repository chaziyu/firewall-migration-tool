"""PAN-OS QoS and DoS rule extraction."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from fwmigrate.vendors.palo_alto.model.firewall.dos import PANDoSRule
from fwmigrate.vendors.palo_alto.model.firewall.qos import PANQoSRule

from ..common import extract_structured, non_empty_text, raw_extra
from ..context import PANWalkContext
from ..registry import PANSectionSpec


def extract_qos_rule(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANQoSRule:
    item = extract_structured(PANQoSRule, rulebase=True, dict_fields={"dscp-marking": "dscp_marking"})(
        element, path, context, source_order, spec
    )
    action_node = element.find("action")
    if action_node is not None:
        if item.qos_class is None:
            class_node = action_node.find("class")
            if class_node is not None:
                item.qos_class = non_empty_text(class_node)
                item.explicit_fields.add("qos_class")
        action_extra = raw_extra(action_node, {"class"} if item.qos_class is not None else set())
        if action_extra:
            item.raw_extra["action"] = action_extra
    return item


def _extract_dos_direction(
    item: PANDoSRule,
    element: ET.Element,
    tag: str,
    zone_field: str,
    iface_field: str,
) -> None:
    node = element.find(tag)
    if node is None:
        return
    direct_members = list(node.findall("member"))
    if direct_members:
        setattr(item, zone_field, [non_empty_text(m) or m.get("name") or "" for m in direct_members])
        item.explicit_fields.add(zone_field)
    zones_node = node.find("zone")
    if zones_node is not None:
        setattr(item, zone_field, [non_empty_text(m) or m.get("name") or "" for m in zones_node.findall("member")])
        item.explicit_fields.add(zone_field)
    intf_node = node.find("interface")
    if intf_node is not None:
        setattr(item, iface_field, [non_empty_text(m) or m.get("name") or "" for m in intf_node.findall("member")])
        item.explicit_fields.add(iface_field)
    dir_extra = raw_extra(node, {"member", "zone", "interface"})
    if dir_extra:
        item.raw_extra[tag] = dir_extra


def extract_dos_rule(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANDoSRule:
    item = extract_structured(
        PANDoSRule,
        rulebase=True,
        dict_fields={"action": "action", "protection": "protection"},
    )(element, path, context, source_order, spec)
    _extract_dos_direction(item, element, "from", "from_zones", "from_interfaces")
    _extract_dos_direction(item, element, "to", "to_zones", "to_interfaces")
    return item
