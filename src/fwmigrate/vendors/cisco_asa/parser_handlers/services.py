"""Cisco ASA service, network-service, and named-group parser handlers."""

from __future__ import annotations

from typing import List, Optional

from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from fwmigrate.vendors.cisco_asa.model.groups import CiscoNamedGroup, CiscoNamedGroupMember
from fwmigrate.vendors.cisco_asa.model.service import (
    CiscoNetworkServiceObject,
    CiscoServiceGroup,
    CiscoServiceGroupMember,
    CiscoServiceObject,
)
from fwmigrate.vendors.cisco_asa.service_parser import parse_service_clause
from ..evaluators import _mark_explicit


def parse_network_service_block(
    parser,
    lines: List[str],
    i: int,
    line_number: int,
    name: str,
    *,
    is_group: bool = False,
) -> int:
    record = CiscoNetworkServiceObject(name=name)
    i += 1
    while i < len(lines) and bool(lines[i][:1].isspace()) and not lines[i].strip().startswith("!"):
        sub = lines[i].strip()
        record.raw_lines.append(sub)
        if sub.lower().startswith("description "):
            record.description = sub.split(maxsplit=1)[1]
        elif is_group or sub.split():
            record.members.append(sub)
        i += 1
    record.source_attributes["combined_address_service_semantics"] = True
    target = parser.config.network_service_groups if is_group else parser.config.network_service_objects
    target.append(parser._with_source_context(record, line_number))
    return i


def parse_named_group_block(parser, lines: List[str], i: int, line_number: int, group_type: str, group_name: str) -> int:
    group = CiscoNamedGroup(name=group_name, group_type=group_type)
    i += 1
    while i < len(lines) and bool(lines[i][:1].isspace()) and not lines[i].strip().startswith("!"):
        sub = lines[i].strip()
        group.raw_lines.append(sub)
        if sub.lower().startswith("description "):
            group.description = sub.split(maxsplit=1)[1]
        else:
            group.members.append(sub)
            parts = sub.split()
            if group_type == "protocol" and parts:
                if parts[0].lower() == "protocol-object" and len(parts) == 2:
                    group.member_entries.append(CiscoNamedGroupMember(type="protocol", value=parts[1], raw=sub))
                elif parts[0].lower() == "group-object" and len(parts) == 2:
                    group.member_entries.append(CiscoNamedGroupMember(type="protocol_group", value=parts[1], raw=sub))
                else:
                    group.extraction_status = "PARSE_ERROR"
                    group.review_reasons.append("Malformed protocol-group member syntax")
            elif group_type == "icmp-type" and parts:
                if parts[0].lower() == "icmp-object" and len(parts) == 2:
                    group.member_entries.append(CiscoNamedGroupMember(type="icmp_type", value=parts[1], raw=sub))
                elif parts[0].lower() == "group-object" and len(parts) == 2:
                    group.member_entries.append(CiscoNamedGroupMember(type="icmp_group", value=parts[1], raw=sub))
                else:
                    group.extraction_status = "PARSE_ERROR"
                    group.review_reasons.append("Malformed ICMP-type-group member syntax")
        i += 1
    target = {
        "protocol": parser.config.protocol_groups,
        "icmp-type": parser.config.icmp_type_groups,
        "user": parser.config.user_groups,
        "security": parser.config.security_groups,
    }[group_type]
    for member in group.member_entries:
        _mark_explicit(member, "type", "value")
    target.append(parser._with_source_context(group, line_number))
    return i


def parse_service_object_block(parser, lines: List[str], i: int, line: str, line_number: int, obj_name: str) -> int:
    obj = CiscoServiceObject(name=obj_name)
    service_definitions: List[str] = []
    i += 1
    while i < len(lines) and bool(lines[i][:1].isspace()) and not lines[i].strip().startswith("!"):
        sub = lines[i].strip()
        obj.raw_lines.append(sub)
        if sub.lower().startswith("service "):
            ports, error = parse_service_clause(sub.split()[1:])
            if service_definitions:
                obj.raw_extra.setdefault("superseded_service_commands", []).append(
                    sanitize_raw_text(service_definitions[-1])
                )
                obj.extraction_status = "PARTIAL"
                obj.requires_manual_review = True
                obj.review_reasons.append("Multiple service specifications were configured; the last command is authoritative")
                parser._record_diagnostic(i + 1, sub, "Multiple service specifications in one service object", "object service", obj.name, extraction_effect="PARTIAL")
            service_definitions.append(sub)
            obj.ports = ports
            if error:
                obj.extraction_status = "PARSE_ERROR"
                obj.requires_manual_review = True
        elif sub.lower().startswith("description "):
            obj.description = sub.split(maxsplit=1)[1]
        else:
            obj.extraction_status = "PARTIAL"
            obj.requires_manual_review = True
        i += 1
    if not obj.ports:
        obj.extraction_status = "PARSE_ERROR"
        obj.requires_manual_review = True
    obj.source_attributes["raw_lines"] = obj.raw_lines
    parser.config.service_objects.append(parser._with_source_context(obj, line_number))
    if obj.extraction_status == "PARSE_ERROR":
        parser._record_diagnostic(line_number, line, "Service object contains malformed or missing service syntax", "object service", obj.name)
    return i


def parse_service_group_block(
    parser,
    lines: List[str],
    i: int,
    line: str,
    line_number: int,
    group_name: str,
    protocol: Optional[str],
) -> int:
    group = CiscoServiceGroup(
        name=group_name,
        protocol=protocol.lower() if protocol else None,
    )
    i += 1
    while i < len(lines) and bool(lines[i][:1].isspace()) and not lines[i].strip().startswith("!"):
        sub = lines[i].strip()
        group.raw_lines.append(sub)
        parts = sub.split()
        lower = sub.lower()
        if lower.startswith("group-object ") and len(parts) >= 2:
            group.members.append(parts[1])
            group.member_entries.append(CiscoServiceGroupMember(type="service_group", value=parts[1], raw=sub))
        elif lower.startswith("service-object object ") and len(parts) >= 3:
            group.members.append(parts[2])
            group.member_entries.append(CiscoServiceGroupMember(type="service_object", value=parts[2], raw=sub))
        elif lower.startswith("service-object "):
            ports, error = parse_service_clause(parts[1:])
            group.service_objects.extend(ports)
            for port in ports:
                group.member_entries.append(CiscoServiceGroupMember(
                    type="inline_service", protocol=port.protocol,
                    source=port.source, destination=port.destination,
                    icmp_type=port.icmp_type, icmp_code=port.icmp_code, raw=sub,
                ))
            if error:
                group.extraction_status = "PARSE_ERROR"
                group.requires_manual_review = True
                group.review_reasons.append(error)
        elif lower.startswith("port-object "):
            if not group.protocol:
                group.extraction_status = "PARTIAL"
                group.requires_manual_review = True
                group.review_reasons.append("port-object requires a declared service-group protocol")
                group.member_entries.append(CiscoServiceGroupMember(type="port_object", raw=sub))
            else:
                pseudo = [group.protocol, "destination", *parts[1:]]
                ports, error = parse_service_clause(pseudo)
                group.service_objects.extend(ports)
                for port in ports:
                    group.member_entries.append(CiscoServiceGroupMember(
                        type="port_object", protocol=port.protocol,
                        destination=port.destination, raw=sub,
                    ))
                if error:
                    group.extraction_status = "PARSE_ERROR"
                    group.requires_manual_review = True
                    group.review_reasons.append(error)
        elif lower.startswith("description "):
            group.description = sub.split(maxsplit=1)[1]
        else:
            group.extraction_status = "PARTIAL"
            group.requires_manual_review = True
        i += 1
    for member in group.member_entries:
        _mark_explicit(member, "type")
        for field in ("value", "protocol", "source", "destination", "icmp_type", "icmp_code"):
            if getattr(member, field) is not None:
                _mark_explicit(member, field)
    parser.config.service_groups.append(parser._with_source_context(group, line_number))
    if group.extraction_status == "PARSE_ERROR":
        parser._record_diagnostic(line_number, line, "Service group contains malformed service syntax", "object-group service", group.name)
    group.source_attributes["raw_lines"] = group.raw_lines
    return i
