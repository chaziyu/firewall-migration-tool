"""PAN-OS Excel row builders (objects)."""

from __future__ import annotations

from typing import Any, Iterator

from ...identity import source_identity
from fwmigrate.source_reporting.address_presentation import address_object_id
from ...reporting.projections.objects import project_addresses
from ...reporting.projections.objects import (
    project_address_groups,
    project_schedules,
    project_services,
    project_tags,
)

from .shared import (
    _PANExcelContext,
    _additional_settings,
    _base,
    _text,
)


def _address_rows(context: _PANExcelContext) -> Iterator[dict[str, Any]]:
    for item, projection in zip(context.config.objects.addresses, project_addresses(context.report_context), strict=True):
        metadata = projection["presentation"]
        row = _base(context, item, "address")
        row.update({"Type": metadata["type"], "Value": metadata["value"],
                    "Address Kind": metadata["address_kind"], "Normalized Value": metadata["normalized_value"],
                    "Effective Type": metadata["effective_vendor_type"], "Type Origin": metadata["type_origin"],
                    "Definition Status": metadata["definition_status"], "Resolution Status": metadata["resolution_status"],
                    "Object ID": metadata["object_id"], "Evidence IDs": _text(metadata["evidence_ids"]),
                    "Interface": _text(projection["interfaces"]), "Tags": _text(projection["tags"]), "Description": projection["description"]})
        yield row

def _address_group_rows(context: _PANExcelContext) -> Iterator[dict[str, Any]]:
    for item, semantic in zip(context.config.objects.address_groups, project_address_groups(context.report_context), strict=True):
        row = _base(context, item, "address-group")
        row["Object ID"] = address_object_id(("palo_alto", *source_identity(item)))
        row.update({"Group Type": "static" if item.static_members is not None else "dynamic" if semantic["dynamic_filter"] is not None else None,
                    "Static Members": _text(semantic["static_members"]), "Dynamic Filter": semantic["dynamic_filter"], "Tags": _text(semantic["tags"]), "Description": item.description})
        yield row

def _service_rows(context: _PANExcelContext) -> Iterator[dict[str, Any]]:
    for item, semantic in zip(context.config.objects.services, project_services(context.report_context), strict=True):
        protocols = [(entry["protocol"], getattr(item, entry["protocol"])) for entry in semantic["protocols"]] or [(None, None)]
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
    for item, semantic in zip(context.config.objects.schedules, project_schedules(context.report_context), strict=True):
        row = _base(context, item, "schedule")
        row.update({"Schedule Type": semantic["kind"] if semantic["kind"] != "unknown" else None,
                    "Daily Entries": _text(semantic["daily"]), "Weekly Entries": _text(semantic["weekly"]),
                    "Non-Recurring Entries": _text(semantic["non_recurring"])})
        yield row
    return


def _tag_rows(context: _PANExcelContext) -> Iterator[dict[str, Any]]:
    for item, semantic in zip(context.config.objects.tags, project_tags(context.report_context), strict=True):
        row = _base(context, item, "tag")
        row.update({"Color": semantic["color"], "Comments": semantic["comments"]})
        yield row
