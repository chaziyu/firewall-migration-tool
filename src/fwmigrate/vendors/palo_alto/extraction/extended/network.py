"""PAN-OS extended section extractors (network)."""

from __future__ import annotations

import xml.etree.ElementTree as ET


from ...model import (
    PANSDWANPathQualityProfile, PANSDWANRule, PANSDWANSaaSQualityProfile,
    PANSDWANTrafficDistributionLink, PANSDWANTrafficDistributionProfile,
)
from ...model.extended_sections import (
    PANVLAN, PANDNSProxy,
)
from ...schema_registry import PANPathSpec
from ...source_context import PANWalkContext
from ..common import raw_extra


from .shared import (
    _entry_list_capture,
    _named,
    _text,
    _value,
    extract_structured,
)


def extract_traffic_distribution(element, path, context, source_order, spec):
    item = _named(PANSDWANTrafficDistributionProfile, element, path, context, source_order, spec)
    if element.find("traffic-distribution") is not None:
        item.distribution_mode = _value(element, "traffic-distribution")
        item.explicit_fields.add("distribution_mode")
    section = element.find("link-tags")
    if section is None:
        section = element.find("link")
    if section is None:
        return item
    item.links = []
    item.explicit_fields.add("links")
    for entry in section.findall("entry"):
        known = {"link-tag", "weight"}
        item.links.append(PANSDWANTrafficDistributionLink(
            link_tag=_value(entry, "link-tag") or entry.get("name"),
            weight=_value(entry, "weight"),
            raw_extra=raw_extra(entry, known),
            explicit_fields={child.tag.replace("-", "_") for child in entry if child.tag in known} | ({"link_tag"} if entry.get("name") else set()),
        ))
    return item

def extract_path_quality(element, path, context, source_order, spec):
    item = _named(PANSDWANPathQualityProfile, element, path, context, source_order, spec)
    for metric, prefix in (("latency", "latency"), ("pkt-loss", "packet_loss"), ("jitter", "jitter")):
        for leaf in ("threshold", "sensitivity"):
            source_path = f"metric/{metric}/{leaf}"
            if element.find(source_path) is not None:
                field = f"{prefix}_{leaf}"
                setattr(item, field, _value(element, source_path))
                item.explicit_fields.add(field)
    return item

def extract_sdwan_rule(element, path, context, source_order, spec):
    item = _named(PANSDWANRule, element, path, context, source_order, spec)
    item.rulebase_position = context.rulebase_position
    for field, source_path in (("traffic_distribution_profile", "action/traffic-distribution-profile"), ("nat_session_failover_action", "action/app-failover-for-nat-sessions")):
        if element.find(source_path) is not None:
            setattr(item, field, _value(element, source_path))
            item.explicit_fields.add(field)
    return item

def extract_sdwan_mode(cls):
    def extract(element, path, context, source_order, spec):
        item = _named(cls, element, path, context, source_order, spec)
        mode = element.find("monitor-mode" if cls is PANSDWANSaaSQualityProfile else "mode")
        branch = next(iter(mode), None) if mode is not None else None
        if branch is not None:
            field = "monitor_mode" if cls is PANSDWANSaaSQualityProfile else "mode"
            setattr(item, field, branch.tag)
            item.explicit_fields.add(field)
            item.raw_extra[mode.tag] = raw_extra(mode, set())
        return item
    return extract

def extract_vlan(element: ET.Element, path: tuple[str, ...], context: PANWalkContext, source_order: int, spec: PANPathSpec):
    item = _named(PANVLAN, element, path, context, source_order, spec)
    vi_node = element.find("virtual-interface")
    if vi_node is not None:
        item.virtual_interface = _value(vi_node, "interface") or _text(vi_node)
        item.explicit_fields.add("virtual_interface")
    mac_node = element.find("mac")
    if mac_node is not None:
        item.mac = _entry_list_capture(mac_node)
        item.explicit_fields.add("mac")
    return item

def extract_dns_proxy(element: ET.Element, path: tuple[str, ...], context: PANWalkContext, source_order: int, spec: PANPathSpec):
    item = extract_structured(
        PANDNSProxy,
        dict_fields={"cache": "cache", "tcp-queries": "tcp_queries"},
        entry_list_fields={"domain-servers": "domain_servers"},
    )(element, path, context, source_order, spec)
    default_node = element.find("default")
    if default_node is not None:
        item.default_primary = _value(default_node, "primary")
        item.default_secondary = _value(default_node, "secondary")
        if item.default_primary is not None:
            item.explicit_fields.add("default_primary")
        if item.default_secondary is not None:
            item.explicit_fields.add("default_secondary")
    return item
