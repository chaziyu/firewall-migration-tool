"""Service, port group, application, time-range, URL, VLAN, and variable-set extractors."""

from __future__ import annotations

from fwmigrate.sanitization.secret_redaction import sanitize_source_attributes

from ....model import (
    CiscoFTDApplication,
    CiscoFTDPortObjectGroup,
    CiscoFTDProtocolPortObject,
    CiscoFTDRecurringTimeRangeEntry,
    CiscoFTDTimeRange,
    CiscoFTDURLCategory,
    CiscoFTDVLANObject,
    CiscoFTDVariableSet,
)
from .context_imports import FMCParsingContext, object_ownership_fields, override_metadata, refs_field


def _protocol_port_object(
    ctx: FMCParsingContext, item: dict, index: int, *, source_path: str
) -> CiscoFTDProtocolPortObject:
    fields = {
        "protocol": ("protocol",),
        "port": ("port", "destinationPort"),
        "end_port": ("endPort", "end_port"),
        "icmp_type": ("icmpType", "icmp_type"),
        "icmp_code": ("icmpCode", "icmp_code"),
        "description": ("description",),
    }
    values = {
        target: item[source]
        for target, spellings in fields.items()
        if (source := next((key for key in spellings if key in item), None)) is not None
    }
    if "ports" in item:
        values["ports"] = item["ports"]
    values.update(object_ownership_fields(ctx, item))
    values["override_metadata"] = override_metadata(item)
    values["explicit_fields"] = [
        target for target, spellings in fields.items() if any(key in item for key in spellings)
    ]
    if "ports" in item:
        values["explicit_fields"].append("ports")
    if values["override_metadata"] is not None:
        values["explicit_fields"].append("override_metadata")
    return ctx.record(item, index, CiscoFTDProtocolPortObject, source_path=source_path, **values)


def _port_object_group(ctx: FMCParsingContext, item: dict, index: int) -> CiscoFTDPortObjectGroup:
    values = {
        "members": refs_field(item, "objects", "members"),
        "description": item.get("description"),
        **object_ownership_fields(ctx, item),
        "override_metadata": override_metadata(item),
        "explicit_fields": [
            field
            for field, key in (("members", "objects"), ("description", "description"))
            if key in item or (field == "members" and "members" in item)
        ],
    }
    if values["override_metadata"] is not None:
        values["explicit_fields"].append("override_metadata")
    return ctx.record(item, index, CiscoFTDPortObjectGroup, source_path="objects/portobjectgroups", **values)


def _adapt_time_range(ctx: FMCParsingContext, item: dict, index: int) -> CiscoFTDTimeRange:
    recurrence_fields = {
        "recurrence_type": "recurrenceType",
        "days": "days",
        "daily_start_time": "dailyStartTime",
        "daily_end_time": "dailyEndTime",
        "range_start_day": "rangeStartDay",
        "range_start_time": "rangeStartTime",
        "range_end_day": "rangeEndDay",
        "range_end_time": "rangeEndTime",
    }

    def recurrence_entry(source: dict):
        def source_value(field: str, key: str):
            value = source[key]
            if field == "days":
                return value if isinstance(value, list) and all(isinstance(day, str) for day in value) else None
            return value if value is None or isinstance(value, str) else None

        return CiscoFTDRecurringTimeRangeEntry(
            **{field: source_value(field, key) for field, key in recurrence_fields.items() if key in source},
            explicit_fields=[field for field, key in recurrence_fields.items() if key in source],
            raw_extra=sanitize_source_attributes(source),
        )

    fields = {
        "description": "description",
        "absolute_start_date_time": "effectiveStartDateTime",
        "absolute_end_date_time": "effectiveEndDateTime",
    }
    values = {
        field: item[key] if item[key] is None or isinstance(item[key], str) else None
        for field, key in fields.items()
        if key in item
    }
    if "recurrenceList" in item:
        values["recurrence_entries"] = (
            [recurrence_entry(entry) for entry in item["recurrenceList"] if isinstance(entry, dict)]
            if isinstance(item["recurrenceList"], list)
            else None
        )
    values["explicit_fields"] = [field for field, key in fields.items() if key in item]
    if "recurrenceList" in item:
        values["explicit_fields"].append("recurrence_entries")
    return ctx.record(item, index, CiscoFTDTimeRange, source_path="objects/timeranges", **values)


def extract_services(ctx: FMCParsingContext) -> dict[str, list]:
    objects = ctx.objects
    protocol_items = [
        (item, f"objects/{collection}")
        for collection in ("protocolportobjects", "icmpv4objects", "icmpv6objects")
        for item in objects.get(collection, [])
    ]
    return {
        "protocol_port_objects": [
            _protocol_port_object(ctx, item, index, source_path=source_path)
            for index, (item, source_path) in enumerate(protocol_items, 1)
        ],
        "port_object_groups": [
            _port_object_group(ctx, item, index)
            for index, item in enumerate(objects.get("portobjectgroups", []), 1)
        ],
        "applications": ctx.object_records("applications", CiscoFTDApplication),
        "variable_sets": ctx.object_records("variablesets", CiscoFTDVariableSet),
        "url_categories": ctx.object_records("urlcategories", CiscoFTDURLCategory),
        "vlan_objects": ctx.object_records("vlanobjects", CiscoFTDVLANObject),
        "time_ranges": [
            _adapt_time_range(ctx, item, i)
            for i, item in enumerate(objects.get("timeranges", []), 1)
        ],
    }
