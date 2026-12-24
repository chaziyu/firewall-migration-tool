"""PAN-OS Excel row builders (objects)."""

from __future__ import annotations

from typing import Any, Iterator

from ...identity import source_identity
from ...address_semantics import classify_address
from fwmigrate.source_reporting.address_presentation import address_object_id, project_address

from .shared import (
    _PANExcelContext,
    _additional_settings,
    _base,
    _scope_id,
    _text,
)


def _address_rows(context: _PANExcelContext) -> Iterator[dict[str, Any]]:
    from ...relationships.address_interfaces import address_interface_associations

    interfaces = address_interface_associations(context.config)
    for item in context.config.addresses:
        variants = [(name, getattr(item, name)) for name in ("ip_netmask", "ip_range", "ip_wildcard", "fqdn") if getattr(item, name) is not None]
        semantics = classify_address(item)
        metadata = project_address(
            vendor="palo_alto",
            identity=("palo_alto", *source_identity(item)),
            name=item.name or "",
            scope_id=_scope_id(item.scope),
            source_section="address",
            source_path=item.source_path,
            source_type=semantics.effective_vendor_type,
            configured_family=None,
            semantics=semantics,
        )
        row = _base(context, item, "address")
        row.update({"Type": _text(name.replace("_", "-") for name, _ in variants), "Value": _text(value for _, value in variants),
                    "Address Kind": metadata["address_kind"], "Normalized Value": metadata["normalized_value"],
                    "Effective Type": metadata["effective_vendor_type"], "Type Origin": metadata["type_origin"],
                    "Definition Status": metadata["definition_status"], "Resolution Status": metadata["resolution_status"],
                    "Object ID": metadata["object_id"], "Evidence IDs": _text(metadata["evidence_ids"]),
                    "Interface": _text(interfaces.get(source_identity(item)[:4], ())), "Tags": _text(item.tags), "Description": item.description})
        yield row

def _address_group_rows(context: _PANExcelContext) -> Iterator[dict[str, Any]]:
    for item in context.config.address_groups:
        row = _base(context, item, "address-group")
        row["Object ID"] = address_object_id(("palo_alto", *source_identity(item)))
        row.update({"Group Type": "static" if item.static_members is not None else "dynamic" if item.dynamic_filter is not None else None,
                    "Static Members": _text(item.static_members), "Dynamic Filter": item.dynamic_filter, "Tags": _text(item.tags), "Description": item.description})
        yield row

def _service_rows(context: _PANExcelContext) -> Iterator[dict[str, Any]]:
    for item in context.config.services:
        protocols = [(name, value) for name, value in (("tcp", item.tcp), ("udp", item.udp)) if value is not None] or [(None, None)]
        for protocol, value in protocols:
            override = value.override if value else None
            row = _base(context, item, "service")
            row.update({"Protocol": protocol, "Destination Port": value.port if value else None, "Source Port": value.source_port if value else None,
                        "Override Enabled": override.enabled if override else None, "Timeout": override.timeout if override else None,
                        "Half-Close Timeout": override.halfclose_timeout if override else None, "Time-Wait Timeout": override.timewait_timeout if override else None,
                        "Tags": _text(item.tags), "Description": item.description})
            row["Additional Settings"] = _additional_settings(
                item.raw_extra,
                {protocol: value.raw_extra} if value and value.raw_extra else {},
                {"override": override.raw_extra} if override and override.raw_extra else {},
            )
            yield row

def _schedule_rows(context: _PANExcelContext) -> Iterator[dict[str, Any]]:
    for item in context.config.schedules:
        recurring = item.recurring
        row = _base(context, item, "schedule")
        row.update({"Schedule Type": "recurring" if recurring is not None else "non-recurring" if item.non_recurring is not None else None,
                    "Daily Entries": _text(recurring.daily if recurring else None), "Weekly Entries": _text(recurring.weekly if recurring else None),
                    "Non-Recurring Entries": _text(item.non_recurring)})
        yield row
    return
