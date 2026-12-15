"""Cisco ASA zone, access-list, access-group, and global MTU parser handlers."""

from __future__ import annotations

import re
from typing import Any, Dict, List

from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from fwmigrate.vendors.cisco_asa.acl_parser import parse_acl_binding, parse_acl_line
from fwmigrate.vendors.cisco_asa.model.acl import CiscoACLRemark
from fwmigrate.vendors.cisco_asa.model.zone import CiscoTrafficZone
from ..evaluators import _mark_explicit


_CONSUMER_PATTERNS = (
    (r"^crypto\s+map\s+\S+\s+\S+\s+match\s+address\s+(\S+)", "crypto-map"),
    (r"^match\s+access-list\s+(\S+)", "class-map"),
    (r"^capture\s+\S+\s+.*\baccess-list\s+(\S+)", "capture"),
    (r"^aaa\s+.*\bmatch\s+(\S+)", "aaa"),
)


def parse_zone_block(parser, lines: List[str], i: int, line: str, line_number: int, zone_name: str) -> int:
    zone = CiscoTrafficZone(
        name=zone_name, raw_lines=[line],
        source_attributes={"raw_command": line},
    )
    i += 1
    while i < len(lines) and bool(lines[i][:1].isspace()) and not lines[i].strip().startswith("!"):
        child = lines[i].strip()
        zone.raw_lines.append(child)
        child_match = re.match(r"^(?:zone-member|interface)\s+(\S+)$", child, re.IGNORECASE)
        if child_match:
            if child_match.group(1) not in zone.members:
                zone.members.append(child_match.group(1))
        else:
            zone.raw_extra.setdefault("unmodeled_lines", []).append(child)
        i += 1
    parser.config.traffic_zones.append(parser._with_source_context(zone, line_number))
    return i


def parse_access_list_statement(parser, line: str, line_number: int, remarks: Dict[str, List[str]]) -> None:
    parts = line.split()
    remark_index = 2 + (2 if len(parts) > 4 and parts[2].lower() == "line" and parts[3].isdigit() else 0)
    if len(parts) > remark_index and parts[remark_index].lower() == "remark":
        acl_name = parts[1]
        sequence = int(parts[3]) if remark_index == 4 else None
        remark = CiscoACLRemark(
            name=f"{acl_name}:{line_number}",
            acl_name=acl_name,
            sequence=sequence,
            source_order=line_number,
            remark=" ".join(parts[remark_index + 1:]),
            raw_line=sanitize_raw_text(line),
            explicit_fields={"acl_name", "remark", "source_order"} | ({"sequence"} if sequence is not None else set()),
        )
        parser.config.acl_remarks.append(parser._with_source_context(remark, line_number))
        return
    rule, error = parse_acl_line(line, line_number, remarks)
    if rule:
        parser.config.access_rules.append(parser._with_source_context(rule, line_number))
        if rule.extraction_status == "PARSE_ERROR":
            parser._record_diagnostic(line_number, line, "; ".join(rule.review_reasons), "access-list", rule.acl_name)
    if error:
        if error.startswith("Unsupported ACL type"):
            parser._record_unsupported(line_number, line, error)
        else:
            parser._record_diagnostic(line_number, line, error, "access-list")


def parse_access_group_statement(parser, line: str, line_number: int) -> None:
    binding = parse_acl_binding(line, line_number)
    if binding:
        parser.config.acl_bindings.append(parser._with_source_context(binding, line_number))
    else:
        parser._record_diagnostic(line_number, line, "Malformed access-group binding", "access-group")


def match_acl_consumer(parser, line: str, line_number: int) -> bool:
    consumer_kind = next(
        (kind for pattern, kind in _CONSUMER_PATTERNS if re.match(pattern, line, re.IGNORECASE)),
        None,
    )
    if not consumer_kind:
        return False
    parser._record_unsupported(line_number, line, f"{consumer_kind} ACL consumer is preserved as extract-only")
    return True


def apply_global_mtu_commands(parser, pending_global_mtu: List[Dict[str, Any]]) -> None:
    for command in pending_global_mtu:
        candidates = [
            item
            for item in parser.config.interfaces
            if getattr(item, "source_context", None) == command["source_context"]
            and command["target"].casefold() in {item.name.casefold(), (item.nameif or "").casefold()}
        ]
        if len(candidates) == 1:
            interface = candidates[0]
            if interface.mtu is not None and interface.mtu != command["value"]:
                interface.source_attributes.setdefault("mtu_history", []).append(interface.mtu)
            interface.mtu = command["value"]
            interface.source_attributes.setdefault("global_mtu_commands", []).append(command["raw_command"])
            _mark_explicit(interface, "mtu")
            interface.source_attributes.setdefault("mtu_source_history", []).append(command)
        else:
            parser._record_unsupported(command["line_number"], command["raw_command"], "Global MTU target is unresolved or ambiguous")
