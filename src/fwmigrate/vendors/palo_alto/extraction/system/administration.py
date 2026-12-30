"""PAN-OS administrator and admin-role extraction."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from fwmigrate.sanitization.secret_redaction import sanitize_source_attributes
from fwmigrate.vendors.palo_alto.model.system.administration import (
    PANAdminRole,
    PANAdminRolePermission,
    PANAdministrator,
)

from ..common import build_named_model, non_empty_text, optional_value, structured_xml_capture
from ..context import PANWalkContext
from ..registry import PANSectionSpec


def extract_admin_role(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANAdminRole:
    item = build_named_model(PANAdminRole, element, path, context, source_order, spec)
    role = element.find("role")
    if role is not None:
        item.permissions = []
        known_scopes = {"device", "panorama", "device-group"}
        known_channels = {"webui", "xmlapi", "restapi", "cli"}
        unknown: dict = {}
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
                    unknown.setdefault(scope.tag, {})[channel.tag] = sanitize_source_attributes(
                        structured_xml_capture(channel)
                    )
                    continue

                def walk(node, parents=()):
                    if not len(node):
                        val = non_empty_text(node)
                        if val is not None:
                            item.permissions.append(
                                PANAdminRolePermission(
                                    channel=channel.tag,
                                    permission_path="/".join(parents) or None,
                                    setting=node.tag,
                                    value=val,
                                )
                            )
                        else:
                            unknown.setdefault(scope.tag, {}).setdefault(channel.tag, {})[node.tag] = val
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
        item.permissions.append(
            PANAdminRolePermission(
                channel=optional_value(entry, "channel"),
                permission_path=optional_value(entry, "permission-path"),
                setting=optional_value(entry, "setting"),
                value=optional_value(entry, "value"),
            )
        )
    return item


def extract_administrator(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANAdministrator:
    item = build_named_model(
        PANAdministrator,
        element,
        path,
        context,
        source_order,
        spec,
        secret_fields=("password_configured",),
        secret_paths={"password_configured": ("password", "phash")},
    )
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
            item.raw_extra["permissions"] = {
                "role-based": {"custom": sanitize_source_attributes(structured_xml_capture(branch))}
            }
        elif branch.tag == "role-type":
            item.role_type = non_empty_text(branch)
            item.explicit_fields.add("role_type")
    return item
