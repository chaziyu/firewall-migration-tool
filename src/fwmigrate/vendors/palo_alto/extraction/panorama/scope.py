"""Extract Panorama containers without changing child configuration ownership."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.panorama.scope import (
    PANPanoramaDevice,
    PANPanoramaScope,
    PANPanoramaVsys,
)

from ..common import raw_extra, structured_xml_capture, value, values


_SCOPE_PATHS = {
    "config/devices/entry/device-group/entry": "device_group",
    "config/devices/entry/template/entry": "template",
    "config/devices/entry/template-stack/entry": "template_stack",
}

# These subtrees are independently inventoried and extracted.
_CHILD_CONFIG = {
    "config", "address", "address-group", "service", "service-group", "application",
    "application-group", "pre-rulebase", "post-rulebase", "schedule", "application-status",
}


def extract_panorama_scopes(records):
    owners = [record for record in records if record.source_path in _SCOPE_PATHS]
    if not owners:
        return []
    by_element = {
        id(record._appendix_element): record
        for record in records
        if record.source_path.endswith(("/devices/entry", "/vsys/entry"))
        and record._appendix_element is not None
    }

    def order(element):
        record = by_element.get(id(element))
        return record.source_order if record else None

    def device(entry):
        extra = raw_extra(entry, set())
        containers = entry.findall("vsys")
        vsys = None
        if len(containers) == 1 and not containers[0].attrib and all(
            child.tag == "entry" and child.get("name") is not None for child in containers[0]
        ):
            vsys = [
                PANPanoramaVsys(name=child.get("name"), source_order=order(child), raw_extra=raw_extra(child, set()))
                for child in containers[0]
            ]
            extra.pop("vsys", None)
        return PANPanoramaDevice(name=entry.get("name"), source_order=order(entry), vsys=vsys, raw_extra=extra)

    result = []
    for record in owners:
        kind = _SCOPE_PATHS[record.source_path]
        node = record._appendix_element
        if node is None:
            continue
        extra = raw_extra(node, _CHILD_CONFIG)
        fields = {}
        for tag, field in (
            ("parent-dg", "parent_device_group"),
            ("description", "description"),
            ("to-sw-version", "software_version"),
            ("authorization-code", "authorization_code_configured"),
        ):
            nodes = node.findall(tag)
            if len(nodes) == 1 and not nodes[0].attrib and not len(nodes[0]):
                fields[field] = (
                    bool((nodes[0].text or "").strip())
                    if tag == "authorization-code"
                    else value(node, tag)
                )
                extra.pop(tag, None)
        for tag, field in (("templates", "templates"), ("reference-templates", "reference_templates")):
            nodes = node.findall(tag)
            if len(nodes) == 1 and not nodes[0].attrib and all(
                child.tag == "member" and not child.attrib and not len(child) for child in nodes[0]
            ):
                fields[field] = values(node, tag)
                extra.pop(tag, None)
        containers = node.findall("devices")
        if len(containers) == 1 and not containers[0].attrib and all(
            child.tag == "entry" and child.get("name") is not None for child in containers[0]
        ):
            fields["devices"] = [device(child) for child in containers[0]]
            extra.pop("devices", None)
        for tag, field in (("settings", "settings"), ("user-group-source", "user_group_source")):
            nodes = node.findall(tag)
            if len(nodes) == 1:
                fields[field] = structured_xml_capture(nodes[0])
                extra.pop(tag, None)
        result.append(
            PANPanoramaScope(
                kind=kind,
                name=record.name,
                source_path=record.source_path,
                source_order=record.source_order,
                scope=record.scope,
                raw_extra=extra,
                explicit_fields=set(fields),
                **fields,
            )
        )
    return result
