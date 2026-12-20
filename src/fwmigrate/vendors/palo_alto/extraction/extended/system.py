"""PAN-OS extended section extractors (system)."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from fwmigrate.sanitization.secret_redaction import sanitize_source_attributes

from ...model import (
    PANAdministrator, PANAdminRole,
)
from ...model.extended_sections import (
    PANSystemSettings, PANManagementServiceRoute, PANMFAServerProfile,
)
from ...sanitization import sanitize_panos_attributes
from ...model.administration import PANAdminRolePermission
from ...model.extended_sections import PANDeviceSetupSetting
from ...schema_registry import PANPathSpec
from ...source_context import PANWalkContext
from ..common import structured_xml_capture


from .shared import (
    _named,
    _text,
    _value,
    extract_structured,
)


def extract_admin_role(element, path, context, source_order, spec):
    item = _named(PANAdminRole, element, path, context, source_order, spec)
    role = element.find("role")
    if role is not None:
        item.permissions = []
        known_scopes = {"device", "panorama", "device-group"}
        known_channels = {"webui", "xmlapi", "restapi", "cli"}
        unknown = {}
        for scope in role:
            if scope.tag not in known_scopes:
                unknown[scope.tag] = sanitize_source_attributes(structured_xml_capture(scope))
                continue
            if item.role_scope is None:
                item.role_scope = scope.tag
                item.explicit_fields.add("role_scope")
            elif item.role_scope != scope.tag:
                unknown[scope.tag] = sanitize_source_attributes(structured_xml_capture(scope))
                continue
            for channel in scope:
                if channel.tag not in known_channels:
                    unknown.setdefault(scope.tag, {})[channel.tag] = sanitize_source_attributes(structured_xml_capture(channel))
                    continue
                def walk(node, parents=()):
                    if not len(node):
                        value = _text(node)
                        if value is not None:
                            item.permissions.append(PANAdminRolePermission(channel=channel.tag, permission_path="/".join(parents) or None, setting=node.tag, value=value))
                        else:
                            unknown.setdefault(scope.tag, {}).setdefault(channel.tag, {})[node.tag] = value
                        return
                    for child in node:
                        walk(child, (*parents, node.tag))
                for leaf in channel:
                    walk(leaf)
        if unknown:
            item.raw_extra["role"] = unknown
        item.explicit_fields.add("permissions")
        return item
    section = element.find("permissions")
    if section is None:
        return item
    item.permissions = []
    for entry in section.findall("entry"):
        item.permissions.append(PANAdminRolePermission(
            channel=_value(entry, "channel"), permission_path=_value(entry, "permission-path"), setting=_value(entry, "setting"), value=_value(entry, "value")))
    return item

def extract_administrator(element, path, context, source_order, spec):
    item = _named(PANAdministrator, element, path, context, source_order, spec, secret_fields=("password_configured",), secret_paths={"password_configured": ("password", "phash")})
    phash = element.find("phash")
    if phash is not None and not phash.attrib and not len(phash) and len(element.findall("phash")) == 1:
        item.raw_extra.pop("phash", None)
    role_based = element.find("permissions/role-based")
    if role_based is None:
        return item
    for branch in role_based:
        if branch.tag in {"devicereader", "deviceadmin", "superreader", "superuser"}:
            item.role_type = "built-in"
            item.built_in_role = branch.tag
            item.explicit_fields.update({"role_type", "built_in_role"})
        elif branch.tag == "custom":
            item.role_type = "custom"
            item.explicit_fields.add("role_type")
            item.raw_extra["permissions"] = {"role-based": {"custom": sanitize_source_attributes(structured_xml_capture(branch))}}
        elif branch.tag == "role-type":
            item.role_type = _text(branch)
            item.explicit_fields.add("role_type")
    return item


def extract_device_setup_setting(element, path, context, source_order, spec):
    extract = extract_structured(PANDeviceSetupSetting, default_name="setting", dict_fields={
        "config": "config", "management": "management", "wildfire": "wildfire", "tcp": "tcp",
        "session": "session", "logging": "logging", "ctd": "ctd", "application": "application",
        "alarm": "alarm", "user-id-collector": "user_id_collector", "advanced-routing": "advanced_routing",
    })
    item = extract(element, path, context, source_order, spec)
    rematches = element.findall("config/rematch")
    if len(element.findall("config")) == 1 and len(rematches) == 1 and not rematches[0].attrib and not len(rematches[0]):
        rematch = rematches[0]
        item.rematch_sessions = _text(rematch)
        item.explicit_fields.add("rematch_sessions")
    return item

def extract_system_settings(element: ET.Element, path: tuple[str, ...], context: PANWalkContext, source_order: int, spec: PANPathSpec):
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
        item.type = branch.tag if branch is not None else _text(type_node)
        item.explicit_fields.add("type")
    perm = element.find("permitted-ip")
    if perm is not None:
        item.permitted_ip = [entry.get("name") or _text(entry) or "" for entry in perm.findall("entry")]
        item.explicit_fields.add("permitted_ip")
    service_routes = element.findall("route/service/entry")
    if service_routes:
        item.service_routes = []
        for entry in service_routes:
            captured = structured_xml_capture(entry)
            settings = dict(captured) if isinstance(captured, dict) else {}
            settings.pop("@attributes", None)
            item.service_routes.append(PANManagementServiceRoute(
                name=entry.get("name"), settings=sanitize_panos_attributes(settings),
            ))
        item.explicit_fields.add("service_routes")
    return item

def extract_mfa_server(element: ET.Element, path: tuple[str, ...], context: PANWalkContext, source_order: int, spec: PANPathSpec):
    item = _named(PANMFAServerProfile, element, path, context, source_order, spec, secret_fields=("secret_configured",), secret_paths={"secret_configured": ("mfa-vendor-type/*/secret", "mfa-config/*/secret", "secret")})
    mvt = element.find("mfa-vendor-type")
    if mvt is not None:
        branch = next(iter(mvt), None)
        item.mfa_vendor_type = branch.tag if branch is not None else _text(mvt)
        item.explicit_fields.add("mfa_vendor_type")
    cfg = element.find("mfa-config")
    if cfg is not None:
        item.mfa_config = sanitize_panos_attributes(structured_xml_capture(cfg))
        item.explicit_fields.add("mfa_config")
    return item
