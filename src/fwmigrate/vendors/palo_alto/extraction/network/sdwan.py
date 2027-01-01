"""PAN-OS SD-WAN profile and rule extraction."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from fwmigrate.vendors.palo_alto.model.network.sdwan import (
    PANSDWANPathQualityProfile,
    PANSDWANRule,
    PANSDWANSaaSQualityProfile,
    PANSDWANTrafficDistributionLink,
    PANSDWANTrafficDistributionProfile,
)

from ..common import build_named_model, optional_value, raw_extra, read_generic_value
from ..context import PANWalkContext
from ..registry import PANSectionSpec


def extract_traffic_distribution(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANSDWANTrafficDistributionProfile:
    item = build_named_model(PANSDWANTrafficDistributionProfile, element, path, context, source_order, spec)
    if element.find("traffic-distribution") is not None:
        item.distribution_mode = read_generic_value(element, "traffic-distribution")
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
        item.links.append(
            PANSDWANTrafficDistributionLink(
                link_tag=optional_value(entry, "link-tag") or entry.get("name"),
                weight=read_generic_value(entry, "weight"),
                raw_extra=raw_extra(entry, known),
                explicit_fields={child.tag.replace("-", "_") for child in entry if child.tag in known}
                | ({"link_tag"} if entry.get("name") else set()),
            )
        )
    return item


def extract_path_quality(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANSDWANPathQualityProfile:
    item = build_named_model(PANSDWANPathQualityProfile, element, path, context, source_order, spec)
    for metric, prefix in (("latency", "latency"), ("pkt-loss", "packet_loss"), ("jitter", "jitter")):
        for leaf in ("threshold", "sensitivity"):
            source_path = f"metric/{metric}/{leaf}"
            if element.find(source_path) is not None:
                field = f"{prefix}_{leaf}"
                setattr(item, field, read_generic_value(element, source_path))
                item.explicit_fields.add(field)
    return item


def extract_sdwan_rule(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANSDWANRule:
    item = build_named_model(PANSDWANRule, element, path, context, source_order, spec)
    item.rulebase_position = context.rulebase_position
    for field, source_path in (
        ("traffic_distribution_profile", "action/traffic-distribution-profile"),
        ("nat_session_failover_action", "action/app-failover-for-nat-sessions"),
    ):
        if element.find(source_path) is not None:
            setattr(item, field, read_generic_value(element, source_path))
            item.explicit_fields.add(field)
    return item


def extract_sdwan_mode(cls):
    def extract(
        element: ET.Element,
        path: tuple[str, ...],
        context: PANWalkContext,
        source_order: int,
        spec: PANSectionSpec,
    ):
        item = build_named_model(cls, element, path, context, source_order, spec)
        mode = element.find("monitor-mode" if cls is PANSDWANSaaSQualityProfile else "mode")
        branch = next(iter(mode), None) if mode is not None else None
        if branch is not None:
            field = "monitor_mode" if cls is PANSDWANSaaSQualityProfile else "mode"
            setattr(item, field, branch.tag)
            item.explicit_fields.add(field)
            item.raw_extra[mode.tag] = raw_extra(mode, set())
        return item

    return extract
