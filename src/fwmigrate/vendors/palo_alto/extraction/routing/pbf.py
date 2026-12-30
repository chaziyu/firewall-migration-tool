"""PAN-OS Policy-Based Forwarding (PBF) rule extraction."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from fwmigrate.vendors.palo_alto.model.routing.policy_based_forwarding import PANPolicyBasedForwardingRule

from ...sanitization import sanitize_panos_attributes
from ..common import build_named_model, capture_dict, non_empty_text, raw_extra, structured_xml_capture
from ..context import PANWalkContext
from ..registry import PANSectionSpec


def extract_pbf_rule(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANPolicyBasedForwardingRule:
    item = build_named_model(PANPolicyBasedForwardingRule, element, path, context, source_order, spec)
    item.rulebase_position = context.rulebase_position
    sym = element.find("enforce-symmetric-return")
    if sym is not None:
        item.enforce_symmetric_return = (
            capture_dict(sym) if len(sym) else {"enabled": non_empty_text(sym)}
        )
        item.explicit_fields.add("enforce_symmetric_return")
    from_node = element.find("from")
    if from_node is not None:
        zones_node = from_node.find("zone")
        if zones_node is not None:
            item.from_zones = [non_empty_text(m) or m.get("name") or "" for m in zones_node.findall("member")]
            item.explicit_fields.add("from_zones")
        intf_node = from_node.find("interface")
        if intf_node is not None:
            item.from_interfaces = [non_empty_text(m) or m.get("name") or "" for m in intf_node.findall("member")]
            item.explicit_fields.add("from_interfaces")
        from_extra = raw_extra(from_node, {"zone", "interface"})
        if from_extra:
            item.raw_extra["from"] = from_extra
    action_node = element.find("action")
    if action_node is not None:
        branch = next(iter(action_node), None)
        if branch is not None:
            item.action = branch.tag
            item.explicit_fields.add("action")
            if branch.tag == "forward":
                egress = branch.find("egress-interface")
                if egress is not None:
                    item.egress_interface = non_empty_text(egress)
                    item.explicit_fields.add("egress_interface")
                nh_node = branch.find("nexthop")
                if nh_node is not None:
                    next_hop = next(iter(nh_node), None)
                    item.nexthop_type = next_hop.tag if next_hop is not None else None
                    item.nexthop = non_empty_text(next_hop) if next_hop is not None else non_empty_text(nh_node)
                    if item.nexthop_type:
                        item.explicit_fields.add("nexthop_type")
                    item.explicit_fields.add("nexthop")
                monitor = branch.find("monitor")
                if monitor is not None:
                    item.forwarding_monitor = sanitize_panos_attributes(structured_xml_capture(monitor))
                    item.explicit_fields.add("forwarding_monitor")
                fwd_extra = raw_extra(branch, {"egress-interface", "nexthop", "monitor"})
                if fwd_extra:
                    item.raw_extra["action"] = {"forward": fwd_extra}
        elif non_empty_text(action_node):
            item.action = non_empty_text(action_node)
            item.explicit_fields.add("action")
    return item
