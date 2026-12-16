"""PAN-OS extended section extractors (policies)."""

from __future__ import annotations

import xml.etree.ElementTree as ET


from ...model import (
    PANVulnerabilityProfile,
)
from ...model.extended_sections import (
    PANQoSRule, PANPBFRule, PANDoSRule,
    PANAntiSpywareProfile, PANDNSSecurityCategory, PANDNSSignatureList, PANDNSException, PANDNSSinkhole, PANInlineCloudModel, PANSpywareExemptIP, PANSpywareSignatureException,
)
from ...sanitization import sanitize_panos_attributes
from ...model.security_profile import PANBlockIPAction, PANVulnerabilityException, PANVulnerabilityRule
from ...schema_registry import PANPathSpec
from ...source_context import PANWalkContext
from ..common import raw_extra, structured_xml_capture


from .shared import (
    _entry_list_capture,
    _named,
    _text,
    _value,
    extract_structured,
)


def extract_vulnerability(element, path, context, source_order, spec):
    item = _named(PANVulnerabilityProfile, element, path, context, source_order, spec)
    inline = element.find("mica-engine-vulnerability-enabled")
    if inline is not None:
        item.inline_models = _entry_list_capture(inline)
        item.explicit_fields.add("inline_models")
    for child_tag, model in (("rules", PANVulnerabilityRule), ("threat-exception", PANVulnerabilityException), ("exceptions", PANVulnerabilityException)):
        if child_tag == "exceptions" and element.find("threat-exception") is not None:
            continue
        child = element.find(child_tag)
        if child is None:
            continue
        entries = []
        field_name = "exceptions" if child_tag != "rules" else "rules"
        setattr(item, field_name, entries)
        for entry in child.findall("entry"):
            exception = child_tag != "rules"
            known = {"threat-name", "host", "vendor-id", "severity", "category", "action", "packet-capture"}
            if not exception and entry.find("cve") is not None and not entry.find("cve").attrib and all(child.tag == "member" and not child.attrib and not len(child) for child in entry.find("cve")):
                known.add("cve")
            if exception:
                known.update({"time-interval", "time-threshold", "time-track-by", "time-attribute", "exempt-ips", "exempt-ip"})
            extra = raw_extra(entry, known)
            fields = ("threat_name", "host", "category", "packet_capture")
            data = {field: _value(entry, field.replace("_", "-")) for field in fields}
            if exception:
                time_attribute = entry.find("time-attribute")
                if time_attribute is not None:
                    data.update(time_interval=_value(time_attribute, "interval"), time_threshold=_value(time_attribute, "threshold"), time_track_by=_value(time_attribute, "track-by"))
                    time_extra = raw_extra(time_attribute, {"interval", "threshold", "track-by"})
                    if time_extra:
                        extra["time-attribute"] = time_extra
                for field, tag in (("time_interval", "time-interval"), ("time_threshold", "time-threshold"), ("time_track_by", "time-track-by")):
                    data[field] = data.get(field) or _value(entry, tag)
            data["vendor_ids"] = _value(entry, "vendor-id")
            if "cve" in known:
                data["cves"] = [(_text(member) or "") for member in entry.findall("cve/member")]
            data["severities"] = _value(entry, "severity")
            action = entry.find("action")
            branch = next(iter(action), None) if action is not None else None
            if branch is not None:
                data["action"] = branch.tag
            elif action is not None:
                data["action"] = _text(action)
            block_ip = action.find("block-ip") if action is not None else None
            if block_ip is not None:
                data["block_ip"] = _extract_block_ip(block_ip)
            if action is not None:
                action_extra = raw_extra(action, {branch.tag} if branch is not None and branch.tag in {"default", "allow", "alert", "drop", "reset-client", "reset-server", "reset-both", "block-ip"} else set())
                if action_extra:
                    extra["action"] = action_extra
            if exception:
                data["exempt_ips"] = _exempt_ips(entry)
                for tag in ("exempt-ips", "exempt-ip"):
                    container = entry.find(tag)
                    if container is not None and (container.attrib or any(
                        child.tag not in {"entry", "member"} or len(child)
                        or (child.tag == "entry" and (not child.get("name") or set(child.attrib) != {"name"}))
                        or (child.tag == "member" and (child.attrib or not _text(child)))
                        for child in container
                    )):
                        extra[tag] = sanitize_panos_attributes(structured_xml_capture(container))
            data = {key: value for key, value in data.items() if value is not None}
            data["name"] = entry.get("name")
            data["raw_extra"] = extra
            explicit_map = {"vendor-id": "vendor_ids", "cve": "cves", "severity": "severities", "exempt-ip": "exempt_ips", "exempt-ips": "exempt_ips"}
            data["explicit_fields"] = {explicit_map.get(child.tag, child.tag.replace("-", "_")) for child in entry if child.tag in known and child.tag != "time-attribute"}
            if exception:
                time_attribute = entry.find("time-attribute")
                if time_attribute is not None:
                    data["explicit_fields"].update(f"time_{field.replace('-', '_')}" for field in ("interval", "threshold", "track-by") if time_attribute.find(field) is not None)
            if block_ip is not None:
                data["explicit_fields"].add("block_ip")
            entries.append(model(**data))
    return item

def _extract_block_ip(element):
    known = {"track-by", "duration"}
    return PANBlockIPAction(
        track_by=_value(element, "track-by"), duration=_value(element, "duration"),
        raw_extra=raw_extra(element, known),
        explicit_fields={child.tag.replace("-", "_") for child in element if child.tag in known},
    )

def _exempt_ips(element):
    for tag in ("exempt-ips", "exempt-ip"):
        container = element.find(tag)
        if container is None:
            continue
        if not len(container):
            return [_text(container)] if _text(container) else []
        return [value for child in container
                if (value := child.get("name") if child.tag == "entry" else _text(child) if child.tag == "member" else None)]
    return None

def extract_anti_spyware(element, path, context, source_order, spec):
    item = extract_structured(
        PANAntiSpywareProfile, dict_fields={"botnet-domains": "botnet_domains"},
        entry_list_fields={"rules": "rules", "threat-exception": "threat_exceptions"},
    )(element, path, context, source_order, spec)
    for tag, field in (("dns-security-categories", "dns_security_categories"),
                       ("advanced-dns-security-categories", "advanced_dns_security_categories")):
        container = element.find(f"botnet-domains/{tag}")
        if container is None:
            continue
        categories = []
        for entry in container.findall("entry"):
            values = {}
            handled = set()
            for source, target in (("action", "action"), ("log-level", "log_level"), ("packet-capture", "packet_capture")):
                nodes = entry.findall(source)
                if len(nodes) == 1 and not list(nodes[0]) and not nodes[0].attrib:
                    handled.add(source)
                    values[target] = _text(nodes[0])
            categories.append(PANDNSSecurityCategory(
                name=entry.get("name"), raw_extra=raw_extra(entry, handled),
                explicit_fields=set(values), **values,
            ))
        setattr(item, field, categories)
        item.explicit_fields.add(field)
    for tag, field, cls in (("lists", "dns_signature_lists", PANDNSSignatureList),
                            ("whitelist", "dns_allow_list", PANDNSException),
                            ("threat-exception", "dns_threat_exceptions", PANDNSException)):
        container = element.find(f"botnet-domains/{tag}")
        if container is None:
            continue
        items = []
        for entry in container.findall("entry"):
            values, handled = {}, set()
            if cls is PANDNSSignatureList:
                nodes = entry.findall("action")
                if len(nodes) == 1 and not nodes[0].attrib and len(nodes[0]) == 1:
                    branch = nodes[0][0]
                    if not branch.attrib and not len(branch) and not (branch.text or "").strip():
                        values["action"] = branch.tag
                        handled.add("action")
                nodes = entry.findall("packet-capture")
                if len(nodes) == 1 and not nodes[0].attrib and not len(nodes[0]):
                    values["packet_capture"] = _text(nodes[0])
                    handled.add("packet-capture")
            items.append(cls(name=entry.get("name"), raw_extra=raw_extra(entry, handled),
                             explicit_fields=set(values), **values))
        setattr(item, field, items)
        item.explicit_fields.add(field)
    sinkhole = element.find("botnet-domains/sinkhole")
    if sinkhole is not None:
        values, handled = {}, set()
        for tag, field in (("ipv4-address", "ipv4_address"), ("ipv6-address", "ipv6_address")):
            nodes = sinkhole.findall(tag)
            if len(nodes) == 1 and not nodes[0].attrib and not len(nodes[0]):
                values[field] = _text(nodes[0])
                handled.add(tag)
        item.dns_sinkhole = PANDNSSinkhole(raw_extra=raw_extra(sinkhole, handled),
                                           explicit_fields=set(values), **values)
        item.explicit_fields.add("dns_sinkhole")
    models = element.find("mica-engine-spyware-enabled")
    if models is not None:
        item.inline_cloud_models = []
        for entry in models.findall("entry"):
            fields, handled = {}, set()
            for tag, target in (("inline-policy-action", "inline_policy_action"), ("local-deep-learning", "local_deep_learning")):
                nodes = entry.findall(tag)
                if len(nodes) == 1 and not nodes[0].attrib and not len(nodes[0]):
                    fields[target] = _text(nodes[0])
                    handled.add(tag)
            item.inline_cloud_models.append(PANInlineCloudModel(name=entry.get("name"), raw_extra=raw_extra(entry, handled), explicit_fields=set(fields), **fields))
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
                fields["packet_capture"] = _text(packet[0])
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
                        members.append(_text(ip) or "")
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
            item.signature_exceptions.append(PANSpywareSignatureException(name=entry.get("name"), raw_extra=extra, explicit_fields=set(fields), **fields))
        item.explicit_fields.add("signature_exceptions")
    return item

def extract_pbf_rule(element: ET.Element, path: tuple[str, ...], context: PANWalkContext, source_order: int, spec: PANPathSpec):
    item = _named(PANPBFRule, element, path, context, source_order, spec)
    item.rulebase_position = context.rulebase_position
    sym = element.find("enforce-symmetric-return")
    if sym is not None:
        item.enforce_symmetric_return = sanitize_panos_attributes(structured_xml_capture(sym)) if len(sym) else {"enabled": _text(sym)}
        item.explicit_fields.add("enforce_symmetric_return")
    from_node = element.find("from")
    if from_node is not None:
        zones_node = from_node.find("zone")
        if zones_node is not None:
            item.from_zones = [_text(m) or m.get("name") or "" for m in zones_node.findall("member")]
            item.explicit_fields.add("from_zones")
        intf_node = from_node.find("interface")
        if intf_node is not None:
            item.from_interfaces = [_text(m) or m.get("name") or "" for m in intf_node.findall("member")]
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
                    item.egress_interface = _text(egress)
                    item.explicit_fields.add("egress_interface")
                nh_node = branch.find("nexthop")
                if nh_node is not None:
                    next_hop = next(iter(nh_node), None)
                    item.nexthop_type = next_hop.tag if next_hop is not None else None
                    item.nexthop = _text(next_hop) if next_hop is not None else _text(nh_node)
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
        elif _text(action_node):
            item.action = _text(action_node)
            item.explicit_fields.add("action")
    return item

def extract_qos_rule(element: ET.Element, path: tuple[str, ...], context: PANWalkContext, source_order: int, spec: PANPathSpec):
    item = extract_structured(PANQoSRule, rulebase=True, dict_fields={"dscp-marking": "dscp_marking"})(
        element, path, context, source_order, spec
    )
    action_node = element.find("action")
    if action_node is not None:
        if item.qos_class is None:
            class_node = action_node.find("class")
            if class_node is not None:
                item.qos_class = _text(class_node)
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
    direct_members = [m for m in node.findall("member")]
    if direct_members:
        setattr(item, zone_field, [_text(m) or m.get("name") or "" for m in direct_members])
        item.explicit_fields.add(zone_field)
    zones_node = node.find("zone")
    if zones_node is not None:
        setattr(item, zone_field, [_text(m) or m.get("name") or "" for m in zones_node.findall("member")])
        item.explicit_fields.add(zone_field)
    intf_node = node.find("interface")
    if intf_node is not None:
        setattr(item, iface_field, [_text(m) or m.get("name") or "" for m in intf_node.findall("member")])
        item.explicit_fields.add(iface_field)
    dir_extra = raw_extra(node, {"member", "zone", "interface"})
    if dir_extra:
        item.raw_extra[tag] = dir_extra

def extract_dos_rule(element: ET.Element, path: tuple[str, ...], context: PANWalkContext, source_order: int, spec: PANPathSpec):
    item = extract_structured(
        PANDoSRule,
        rulebase=True,
        dict_fields={"action": "action", "protection": "protection"},
    )(element, path, context, source_order, spec)
    _extract_dos_direction(item, element, "from", "from_zones", "from_interfaces")
    _extract_dos_direction(item, element, "to", "to_zones", "to_interfaces")
    return item
