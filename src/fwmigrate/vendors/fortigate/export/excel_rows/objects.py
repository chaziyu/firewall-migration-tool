"""FortiGate Excel row builders (objects)."""

from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING, Any, Iterator, Sequence


from ...security.extraction import sanitize_source_attributes
from ...report_values import address_value
from ...address_semantics import classify_address
from fwmigrate.source_reporting.address_presentation import project_address, address_object_id
from ...relationships.references import (
    resolve_internet_service_name,
)
from ..excel_common import (
    _add_analysis_status,
    _model_rows,
    _overlay_raw,
    _overlay_safe_raw,
)

if TYPE_CHECKING:
    from ..excel import _ExcelContext


def _address_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    occurrences: dict[tuple[str | None, str, str], int] = defaultdict(int)
    version = context.extracted.source_metadata.fortios_version
    for item in context.config.addresses:
        value = address_value(item)
        section = "firewall address6" if item.address_family == "ipv6" else "firewall address"
        occurrence_key = (item.vdom, section, item.name)
        occurrence = occurrences[occurrence_key]
        occurrences[occurrence_key] += 1
        metadata = project_address(
            vendor="fortigate",
            identity=("fortigate", item.vdom, section, item.address_family, item.name, occurrence),
            name=item.name,
            scope_id=item.vdom,
            source_section=section,
            source_path=None,
            source_type=item.type,
            configured_family=item.address_family,
            semantics=classify_address(item, fortios_version=version),
            selector_interface=item.interface,
            associated_interface=item.associated_interface,
        )
        row = {
            "Name": item.name,
            "Type": item.type,
            "Value": value,
            "Address Kind": metadata["address_kind"],
            "Normalized Value": metadata["normalized_value"],
            "Effective Type": metadata["effective_vendor_type"],
            "Type Origin": metadata["type_origin"],
            "Definition Status": metadata["definition_status"],
            "Resolution Status": metadata["resolution_status"],
            "Object ID": metadata["object_id"],
            "Evidence IDs": ", ".join(metadata["evidence_ids"]),
            "Source Explicit Fields": sorted(item.explicit_fields),
            "Address Family": item.address_family,
            "Selector Interface": item.interface,
            "Country": item.country,
            "MAC Addresses": item.macaddr,
            "Subtype": item.sub_type,
            "Object Tag": item.obj_tag,
            "Object Type": item.obj_type,
            "Tag Type": item.tag_type,
            "Associated Interface": item.associated_interface,
            "Allow Routing": item.allow_routing,
            "Tags": [
                tag
                for entry in item.tagging
                for tag in entry.tags
            ],
            "Description": item.comment,
            "VDOM": item.vdom,
            "Additional Settings": sanitize_source_attributes(item.raw_extra),
        }
        _add_analysis_status(
            row,
            context,
            vdom=item.vdom,
            names=(item.name,),
            domains=("address6",) if item.address_family == "ipv6" else ("address",),
            extra_reasons=(value,) if value and value.startswith(("Unknown:", "Unsupported address type:", "Ambiguous:")) else (),
        )
        _overlay_safe_raw(row, row["Additional Settings"], headers)
        yield row

def _wildcard_fqdn_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for item in context.config.wildcard_fqdns:
        row = {
            "Name": item.name,
            "Wildcard FQDN": item.wildcard_fqdn,
            "Description": item.comment,
            "VDOM": item.vdom,
            "Additional Settings": sanitize_source_attributes(item.raw_extra),
        }
        _add_analysis_status(row, context, vdom=item.vdom, names=(item.name,), domains=('wildcard_fqdn',))
        yield row

def _address_group_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for item in context.config.address_groups:
        row = {
            "Name": item.name,
            "Object ID": address_object_id(("fortigate", item.vdom, "firewall addrgrp6" if item.address_family == "ipv6" else "firewall addrgrp", item.address_family, item.name, 0)),
            "Members": item.members,
            "Address Family": item.address_family,
            "Exclusion Enabled": item.exclude,
            "Exclude Members": item.exclude_members,
            "Description": item.comment,
            "Allow Routing": item.allow_routing,
            "Group Type": item.type,
            "Tags": [tag for entry in item.tagging for tag in entry.tags],
            "VDOM": item.vdom,
            "Additional Settings": sanitize_source_attributes(item.raw_extra),
        }
        _add_analysis_status(
            row,
            context,
            vdom=item.vdom,
            names=(item.name,),
            domains=("address_group6",)
            if item.address_family == "ipv6"
            else ("address_group",),
        )
        _overlay_safe_raw(row, row["Additional Settings"], headers)
        yield row

def _service_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    yield from _model_rows(context, context.config.services, headers, {
        "Name": "name", "Protocol": "protocol", "TCP Port Range": "tcp_portrange",
        "UDP Port Range": "udp_portrange", "SCTP Port Range": "sctp_portrange",
        "Protocol Number": "protocol_number", "ICMP Type": "icmptype", "ICMP Code": "icmpcode",
        "Category": "category", "Proxy": "proxy", "Session TTL": "session_ttl",
        "Description": "comment", "VDOM": "vdom",
    }, domains=("service",))

def _service_group_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    yield from _model_rows(context, context.config.service_groups, headers, {
        "Name": "name", "Members": "members", "Proxy": "proxy",
        "Description": "comment", "VDOM": "vdom",
    }, domains=("service_group",))

def _service_category_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    yield from _model_rows(context, context.config.service_categories, headers, {
        "Name": "name", "Description": "comment", "VDOM": "vdom",
    }, domains=("service_category",))

def _one_time_schedule_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    yield from _model_rows(context, context.config.one_time_schedules, headers, {
        "Name": "name", "Start": "start", "End": "end", "Start UTC": "start_utc",
        "End UTC": "end_utc", "Expiration Days": "expiration_days", "Color": "color",
        "Fabric Object": "fabric_object", "VDOM": "vdom",
    }, domains=("schedule", "schedule_onetime"))

def _recurring_schedule_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    yield from _model_rows(context, context.config.recurring_schedules, headers, {
        "Name": "name", "Days": "days", "Start": "start", "End": "end",
        "Color": "color", "Fabric Object": "fabric_object", "VDOM": "vdom",
    }, domains=("schedule", "schedule_recurring"))

def _schedule_group_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    yield from _model_rows(context, context.config.schedule_groups, headers, {
        "Name": "name", "Members": "members", "Color": "color",
        "Fabric Object": "fabric_object", "VDOM": "vdom",
    }, domains=("schedule_group",))

def _derived_service_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    source = {(item.vdom, item.name): item for item in context.config.services}
    for item in context.derived.services.services:
        source_item = source.get((item.vdom, item.source_name or item.name))
        row = {
            "Name": item.name,
            "Source Service": item.source_name,
            "Object Type": "Service",
            "Origin": "Derived",
            "Protocol": item.protocol,
            "Destination Port": item.port,
            "Source Port": item.source_port,
            "Protocol Number": item.protocol_number,
            "ICMP Type": item.icmp_type,
            "ICMP Code": item.icmp_code,
            "Generated": item.generated,
            "Description": item.comment,
            "VDOM": item.vdom,
        }
        _add_analysis_status(
            row,
            context,
            vdom=item.vdom,
            names=(item.source_name, item.name),
            domains=('service',),
        )
        if source_item is not None:
            _overlay_raw(row, source_item.raw_extra, headers)
        yield row

    source = {(item.vdom, item.name): item for item in context.config.service_groups}
    for item in context.derived.services.groups:
        source_item = source.get((item.vdom, item.name))
        row = {
            "Name": item.name,
            "Object Type": "Service Group",
            "Origin": "Derived",
            "Members": list(item.members) if item.members is not None else None,
            "Generated": item.generated,
            "Description": item.comment,
            "VDOM": item.vdom,
        }
        _add_analysis_status(row, context, vdom=item.vdom, names=(item.name,), domains=('service_group', 'service'))
        if source_item is not None:
            _overlay_raw(row, source_item.raw_extra, headers)
        yield row

def _internet_service_name_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for policy in context.config.policies:
        for direction, names, enabled in (
            ("Destination", policy.internet_service_name or (), policy.internet_service),
            ("Source", policy.internet_service_src_name or (), policy.internet_service_src),
        ):
            for name in names:
                status, target = resolve_internet_service_name(context.derived.references, vdom=policy.vdom, name=name)
                row = {
                    "Direction": direction, "Policy ID": policy.policy_id, "Policy Name": policy.name,
                    "Policy Status": policy.status, "Enabled": enabled, "Name": name,
                    "Catalog ID": target.internet_service_id if target else None,
                    "Resolution Status": status, "VDOM": policy.vdom,
                }
                extra = (f"Internet service {name!r} is {status.lower()} in this VDOM.",) if status != "Resolved" else ()
                _add_analysis_status(row, context, vdom=policy.vdom, names=(policy.policy_id, policy.name), extra_reasons=extra)
                yield row

def _multicast_address_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(context, context.config.multicast_addresses, headers, {
        "Name": "name", "Family": "family", "Start IP": "start_ip", "End IP": "end_ip",
        "IPv6 Prefix": "ip6", "Visibility": "visibility", "VDOM": "vdom",
    }, domains=("multicast_address",))

def _proxy_address_rows(context: _ExcelContext, headers: Sequence[str]):
    return _model_rows(context, context.config.proxy_addresses, headers,
                       {"Name": "name", "VDOM": "vdom", "Type": "type", "Host Regex": "host_regex"})
