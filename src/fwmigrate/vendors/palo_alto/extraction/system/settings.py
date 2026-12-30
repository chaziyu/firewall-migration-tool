"""PAN-OS system settings and device setup extraction."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from fwmigrate.vendors.palo_alto.model.system.settings import (
    PANDeviceSetupSetting,
    PANManagementServiceRoute,
    PANSystemSettings,
)

from ...sanitization import sanitize_panos_attributes
from ..common import extract_structured, non_empty_text, structured_xml_capture
from ..context import PANWalkContext
from ..registry import PANSectionSpec


def extract_device_setup_setting(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANDeviceSetupSetting:
    extract = extract_structured(
        PANDeviceSetupSetting,
        default_name="setting",
        dict_fields={
            "config": "config",
            "management": "management",
            "wildfire": "wildfire",
            "tcp": "tcp",
            "session": "session",
            "logging": "logging",
            "ctd": "ctd",
            "application": "application",
            "alarm": "alarm",
            "user-id-collector": "user_id_collector",
            "advanced-routing": "advanced_routing",
        },
    )
    item = extract(element, path, context, source_order, spec)
    rematches = element.findall("config/rematch")
    if len(element.findall("config")) == 1 and len(rematches) == 1 and not rematches[0].attrib and not len(rematches[0]):
        item.rematch_sessions = non_empty_text(rematches[0])
        item.explicit_fields.add("rematch_sessions")
    return item


def extract_system_settings(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANSystemSettings:
    extractor = extract_structured(
        PANSystemSettings,
        default_name="system",
        dict_fields={
            "dns-setting": "dns_setting",
            "ntp-servers": "ntp_servers",
            "service": "service",
            "route": "route",
            "panorama": "panorama",
            "snmp-setting": "snmp_setting",
            "ssh": "ssh",
            "update-schedule": "update_schedule",
        },
    )
    item = extractor(element, path, context, source_order, spec)
    type_node = element.find("type")
    if type_node is not None:
        branch = next(iter(type_node), None)
        item.type = branch.tag if branch is not None else non_empty_text(type_node)
        item.explicit_fields.add("type")
    perm = element.find("permitted-ip")
    if perm is not None:
        item.permitted_ip = [entry.get("name") or non_empty_text(entry) or "" for entry in perm.findall("entry")]
        item.explicit_fields.add("permitted_ip")
    service_routes = element.findall("route/service/entry")
    if service_routes:
        item.service_routes = []
        for entry in service_routes:
            captured = structured_xml_capture(entry)
            settings = dict(captured) if isinstance(captured, dict) else {}
            settings.pop("@attributes", None)
            item.service_routes.append(
                PANManagementServiceRoute(
                    name=entry.get("name"),
                    settings=sanitize_panos_attributes(settings),
                )
            )
        item.explicit_fields.add("service_routes")
    return item
