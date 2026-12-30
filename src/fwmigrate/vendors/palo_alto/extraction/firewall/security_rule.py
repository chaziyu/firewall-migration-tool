"""PAN-OS security rule and default security rule extraction."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from fwmigrate.vendors.palo_alto.model.firewall.security_rule import (
    PANDefaultSecurityRule,
    PANProfileSetting,
    PANRuleTarget,
    PANRuleTargetDevice,
    PANSecurityRule,
)

from ..common import (
    common_source_kwargs,
    raw_extra,
    source_fields,
    structured_xml_capture,
    typed_fields,
    value,
    values,
)
from ..context import PANWalkContext
from ..registry import PANSectionSpec


def _rule_target(element: ET.Element) -> PANRuleTarget | None:
    targets = element.findall("target")
    if len(targets) != 1:
        return None
    node = targets[0]
    extra = raw_extra(node, set())
    fields: dict[str, object] = {}
    negate = node.findall("negate")
    if len(negate) == 1 and not negate[0].attrib and not len(negate[0]):
        fields["negate"] = value(node, "negate")
        extra.pop("negate", None)
    devices = node.findall("devices")
    if len(devices) == 1 and not devices[0].attrib and all(
        child.tag == "entry" and child.get("name") is not None for child in devices[0]
    ):
        rows = []
        for entry in devices[0]:
            remainder = raw_extra(entry, set())
            vsys = entry.findall("vsys")
            names = None
            if len(vsys) == 1 and not vsys[0].attrib and all(
                child.tag == "entry"
                and child.get("name") is not None
                and not len(child)
                and set(child.attrib) == {"name"}
                and not (child.text or "").strip()
                for child in vsys[0]
            ):
                names = [child.get("name") for child in vsys[0]]
                remainder.pop("vsys", None)
            rows.append(PANRuleTargetDevice(name=entry.get("name"), vsys=names, raw_extra=remainder))
        fields["devices"] = rows
        extra.pop("devices", None)
    tags = node.findall("tags")
    if len(tags) == 1 and not tags[0].attrib and all(
        child.tag == "member" and not child.attrib and not len(child) for child in tags[0]
    ):
        fields["tags"] = values(node, "tags")
        extra.pop("tags", None)
    return PANRuleTarget(**fields, raw_extra=extra)


def _profile(element: ET.Element) -> PANProfileSetting | None:
    node = element.find("profile-setting")
    if node is None:
        return None
    profiles_node = node.find("profiles")
    profiles = (
        {child.tag: values(profiles_node, child.tag) or [] for child in profiles_node}
        if profiles_node is not None
        else None
    )
    extra, explicit = typed_fields(node, {"group", "profiles"}, {"group": "groups"})
    if profiles_node is not None:
        profiles_extra = {}
        for child in profiles_node:
            child_extra = raw_extra(child, {"member"})
            if child_extra:
                profiles_extra[child.tag] = child_extra
        if profiles_extra:
            extra["profiles-extra"] = profiles_extra
    return PANProfileSetting(
        groups=values(node, "group"),
        profiles=profiles,
        raw_extra=extra,
        explicit_fields={"groups" if item == "group" else item for item in explicit},
    )


def _fields(element: ET.Element, spec: PANSectionSpec):
    extra, explicit = source_fields(element, spec)
    explicit.discard("option")
    return extra, explicit


def extract_security_rule(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANSecurityRule:
    extra, explicit = _fields(element, spec)
    target = _rule_target(element)
    if target is not None:
        extra.pop("target", None)
        explicit.add("target")
    direct = value(element, "disable-server-response-inspection")
    option = element.find("option")
    nested = value(option, "disable-server-response-inspection")
    if nested is not None:
        explicit.add("disable_server_response_inspection")
    if direct is not None and nested is not None and direct != nested:
        extra["conflicting-source-fields"] = {
            "disable-server-response-inspection": {
                "direct": direct,
                "option": structured_xml_capture(option),
            }
        }
        resolved = None
    else:
        resolved = direct if direct is not None else nested
    return PANSecurityRule(
        **common_source_kwargs(element, path, context, source_order, include_rulebase=True),
        from_zones=values(element, "from"),
        to_zones=values(element, "to"),
        source=values(element, "source"),
        destination=values(element, "destination"),
        source_user=values(element, "source-user"),
        application=values(element, "application"),
        service=values(element, "service"),
        category=values(element, "category"),
        source_hip=values(element, "source-hip"),
        destination_hip=values(element, "destination-hip"),
        hip_profiles=values(element, "hip-profiles"),
        target=target,
        negate_source=value(element, "negate-source"),
        negate_destination=value(element, "negate-destination"),
        schedule=value(element, "schedule"),
        action=value(element, "action"),
        rule_type=value(element, "rule-type"),
        description=value(element, "description"),
        tags=values(element, "tag"),
        group_tag=value(element, "group-tag"),
        log_start=value(element, "log-start"),
        log_end=value(element, "log-end"),
        log_setting=value(element, "log-setting"),
        disabled=value(element, "disabled"),
        profile_setting=_profile(element),
        disable_inspect=value(element, "disable-inspect"),
        disable_server_response_inspection=resolved,
        icmp_unreachable=value(element, "icmp-unreachable"),
        saas_user_list=values(element, "saas-user-list"),
        saas_tenant_list=values(element, "saas-tenant-list"),
        raw_extra=extra,
        explicit_fields=explicit,
    )


def extract_default_security_rule(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANDefaultSecurityRule:
    extra, explicit = _fields(element, spec)
    direct = value(element, "disable-server-response-inspection")
    option = element.find("option")
    nested = value(option, "disable-server-response-inspection")
    if nested is not None:
        explicit.add("disable_server_response_inspection")
    if direct is not None and nested is not None:
        extra["conflicting-source-fields"] = {
            "disable-server-response-inspection": {
                "direct": direct,
                "option": structured_xml_capture(option),
            }
        }
        resolved = direct if direct == nested else None
    else:
        resolved = direct if direct is not None else nested
    return PANDefaultSecurityRule(
        **common_source_kwargs(element, path, context, source_order, include_rulebase=True),
        action=value(element, "action"),
        disabled=value(element, "disabled"),
        log_start=value(element, "log-start"),
        log_end=value(element, "log-end"),
        log_setting=value(element, "log-setting"),
        description=value(element, "description"),
        tags=values(element, "tag"),
        group_tag=value(element, "group-tag"),
        profile_setting=_profile(element),
        disable_server_response_inspection=resolved,
        icmp_unreachable=value(element, "icmp-unreachable"),
        raw_extra=extra,
        explicit_fields=explicit,
    )
