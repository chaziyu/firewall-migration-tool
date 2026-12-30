"""PAN-OS anti-spyware profile extraction."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from fwmigrate.vendors.palo_alto.model.security.profiles import (
    PANAntiSpywareProfile,
    PANDNSException,
    PANDNSSecurityCategory,
    PANDNSSignatureList,
    PANDNSSinkhole,
    PANInlineCloudModel,
    PANSpywareExemptIP,
    PANSpywareSignatureException,
)

from ...sanitization import sanitize_panos_attributes
from ..common import extract_structured, non_empty_text, raw_extra, structured_xml_capture
from ..context import PANWalkContext
from ..registry import PANSectionSpec


def extract_anti_spyware(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANAntiSpywareProfile:
    item = extract_structured(
        PANAntiSpywareProfile,
        dict_fields={"botnet-domains": "botnet_domains"},
        entry_list_fields={"rules": "rules", "threat-exception": "threat_exceptions"},
    )(element, path, context, source_order, spec)
    for tag, field in (
        ("dns-security-categories", "dns_security_categories"),
        ("advanced-dns-security-categories", "advanced_dns_security_categories"),
    ):
        container = element.find(f"botnet-domains/{tag}")
        if container is None:
            continue
        categories = []
        for entry in container.findall("entry"):
            entry_values = {}
            handled = set()
            for source, target in (("action", "action"), ("log-level", "log_level"), ("packet-capture", "packet_capture")):
                nodes = entry.findall(source)
                if len(nodes) == 1 and not list(nodes[0]) and not nodes[0].attrib:
                    handled.add(source)
                    entry_values[target] = non_empty_text(nodes[0])
            categories.append(
                PANDNSSecurityCategory(
                    name=entry.get("name"),
                    raw_extra=raw_extra(entry, handled),
                    explicit_fields=set(entry_values),
                    **entry_values,
                )
            )
        setattr(item, field, categories)
        item.explicit_fields.add(field)
    for tag, field, cls in (
        ("lists", "dns_signature_lists", PANDNSSignatureList),
        ("whitelist", "dns_allow_list", PANDNSException),
        ("threat-exception", "dns_threat_exceptions", PANDNSException),
    ):
        container = element.find(f"botnet-domains/{tag}")
        if container is None:
            continue
        items = []
        for entry in container.findall("entry"):
            entry_values, handled = {}, set()
            if cls is PANDNSSignatureList:
                nodes = entry.findall("action")
                if len(nodes) == 1 and not nodes[0].attrib and len(nodes[0]) == 1:
                    branch = nodes[0][0]
                    if not branch.attrib and not len(branch) and not (branch.text or "").strip():
                        entry_values["action"] = branch.tag
                        handled.add("action")
                nodes = entry.findall("packet-capture")
                if len(nodes) == 1 and not nodes[0].attrib and not len(nodes[0]):
                    entry_values["packet_capture"] = non_empty_text(nodes[0])
                    handled.add("packet-capture")
            items.append(
                cls(
                    name=entry.get("name"),
                    raw_extra=raw_extra(entry, handled),
                    explicit_fields=set(entry_values),
                    **entry_values,
                )
            )
        setattr(item, field, items)
        item.explicit_fields.add(field)
    sinkhole = element.find("botnet-domains/sinkhole")
    if sinkhole is not None:
        entry_values, handled = {}, set()
        for tag, field in (("ipv4-address", "ipv4_address"), ("ipv6-address", "ipv6_address")):
            nodes = sinkhole.findall(tag)
            if len(nodes) == 1 and not nodes[0].attrib and not len(nodes[0]):
                entry_values[field] = non_empty_text(nodes[0])
                handled.add(tag)
        item.dns_sinkhole = PANDNSSinkhole(
            raw_extra=raw_extra(sinkhole, handled),
            explicit_fields=set(entry_values),
            **entry_values,
        )
        item.explicit_fields.add("dns_sinkhole")
    models = element.find("mica-engine-spyware-enabled")
    if models is not None:
        item.inline_cloud_models = []
        for entry in models.findall("entry"):
            fields, handled = {}, set()
            for tag, target in (("inline-policy-action", "inline_policy_action"), ("local-deep-learning", "local_deep_learning")):
                nodes = entry.findall(tag)
                if len(nodes) == 1 and not nodes[0].attrib and not len(nodes[0]):
                    fields[target] = non_empty_text(nodes[0])
                    handled.add(tag)
            item.inline_cloud_models.append(
                PANInlineCloudModel(
                    name=entry.get("name"),
                    raw_extra=raw_extra(entry, handled),
                    explicit_fields=set(fields),
                    **fields,
                )
            )
        item.explicit_fields.add("inline_cloud_models")
        container_extra = raw_extra(models, {"entry"})
        if container_extra:
            item.raw_extra["mica-engine-spyware-enabled"] = container_extra
        else:
            item.raw_extra.pop("mica-engine-spyware-enabled", None)
    exceptions = element.find("threat-exception")
    if exceptions is not None:
        item.signature_exceptions = []
        for entry in exceptions.findall("entry"):
            fields, handled = {}, set()
            packet = entry.findall("packet-capture")
            if len(packet) == 1 and not packet[0].attrib and not len(packet[0]):
                fields["packet_capture"] = non_empty_text(packet[0])
                handled.add("packet-capture")
            actions = entry.findall("action")
            if len(actions) == 1 and not actions[0].attrib and len(actions[0]) == 1 and not (actions[0].text or "").strip():
                branch = actions[0][0]
                if not branch.attrib and not (branch.text or "").strip():
                    fields["action"] = branch.tag
                    if len(branch):
                        fields["action_settings"] = sanitize_panos_attributes(structured_xml_capture(branch))
                    handled.add("action")
            containers = entry.findall("exempt-ip")
            if len(containers) == 1:
                container = containers[0]
                exempt, members = [], []
                for position, ip in enumerate(container):
                    if ip.tag == "entry":
                        exempt.append(PANSpywareExemptIP(name=ip.get("name"), source_index=position, raw_extra=raw_extra(ip, set())))
                    elif ip.tag == "member" and not ip.attrib and not len(ip):
                        members.append(non_empty_text(ip) or "")
                fields["exempt_ips"] = exempt
                if members:
                    fields["exempt_ip_members"] = members
                valid_members = all(not ip.attrib and not len(ip) for ip in container.findall("member"))
                unknown = raw_extra(container, {"entry", "member"} if valid_members else {"entry"})
                if unknown:
                    fields.setdefault("raw_extra", {})["exempt-ip"] = unknown
                handled.add("exempt-ip")
            extra = raw_extra(entry, handled)
            extra.update(fields.pop("raw_extra", {}))
            item.signature_exceptions.append(
                PANSpywareSignatureException(
                    name=entry.get("name"),
                    raw_extra=extra,
                    explicit_fields=set(fields),
                    **fields,
                )
            )
        item.explicit_fields.add("signature_exceptions")
    return item
