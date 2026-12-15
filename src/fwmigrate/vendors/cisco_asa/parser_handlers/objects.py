"""Cisco ASA object, alias, and time-range parser handlers."""

from __future__ import annotations

import ipaddress
import re
from datetime import date
from typing import List, Optional, Tuple

from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from fwmigrate.vendors.cisco_asa.model.address import (
    CiscoNameAlias,
    CiscoNetworkGroup,
    CiscoNetworkGroupMember,
    CiscoNetworkObject,
)
from fwmigrate.vendors.cisco_asa.model.schedule import CiscoTimeRange, CiscoTimeRangeClause
from fwmigrate.vendors.cisco_asa.net_utils import normalize_ipv4_network
from ..evaluators import _mark_explicit


def _resolve_declared_name_alias(self, token: str, line_number: Optional[int] = None) -> Optional[CiscoNameAlias]:
    context = self._line_contexts.get(line_number) if line_number is not None else None
    for item in reversed(self.config.name_aliases):
        if item.source_context == context and item.name == token:
            return item
    return None


def _parse_name_alias_line(self, line: str, line_number: int) -> None:
    parts = line.split()
    if len(parts) < 3:
        self._record_diagnostic(line_number, line, "Malformed name alias statement", "name")
        return
    ip_token, alias_name = parts[1], parts[2]
    safe = sanitize_raw_text(line)
    description = None
    unmodeled: list[str] = []
    if len(parts) > 3:
        if parts[3].lower() == "description":
            desc_match = re.match(r"^name\s+\S+\s+\S+\s+description(?:\s+(.*))?$", line, re.I)
            description = desc_match.group(1) if desc_match and desc_match.group(1) is not None else ""
        else:
            unmodeled = [sanitize_raw_text(token) for token in parts[3:]]
    address_family = None
    normalized_ip = ip_token
    invalid_ip = False
    try:
        addr = ipaddress.ip_address(ip_token)
        normalized_ip = str(addr)
        address_family = f"ipv{addr.version}"
    except ValueError:
        invalid_ip = True
    record = CiscoNameAlias(
        name=alias_name,
        ip_address=normalized_ip,
        description=description,
        address_family=address_family,
        source_order=line_number,
        raw_line=safe,
        source_attributes={"raw_command": safe, "source_line_number": line_number},
    )
    _mark_explicit(record, "name", "ip_address")
    if description is not None:
        _mark_explicit(record, "description")
    if address_family is not None:
        _mark_explicit(record, "address_family")
    if unmodeled:
        record.raw_extra["unmodeled_tokens"] = unmodeled
        record.extraction_status = "PARTIAL"
        record.requires_manual_review = True
    if invalid_ip:
        record.extraction_status = "PARSE_ERROR"
        record.requires_manual_review = True
        self._record_diagnostic(line_number, line, "Invalid IP address in name alias", "name", alias_name)
    self.config.name_aliases.append(self._with_source_context(record, line_number))


def _parse_network_object(self, name: str, block: List[str]) -> CiscoNetworkObject:
    obj = CiscoNetworkObject(name=name, raw_lines=list(block))
    defined = False
    for sub in block:
        parts = sub.split()
        lower = sub.lower()
        if lower.startswith(("host ", "subnet ", "range ", "fqdn ")):
            obj.source_attributes.setdefault("address_definitions", []).append(sub)
        if lower.startswith("host ") and len(parts) == 2:
            try:
                address = ipaddress.ip_address(parts[1])
                value = str(address)
                if defined and (obj.type, obj.value) != ("host", value):
                    obj.source_attributes.setdefault("conflicting_definitions", []).append(sub)
                    obj.extraction_status = "PARSE_ERROR"
                    obj.requires_manual_review = True
                elif not defined:
                    obj.type, obj.value = "host", value
                    obj.address_family = f"ipv{address.version}"
                    defined = True
            except ValueError:
                obj.source_attributes["invalid_host"] = parts[1]
                obj.extraction_status = "PARSE_ERROR"
                obj.requires_manual_review = True
        elif lower.startswith("host "):
            obj.extraction_status = "PARSE_ERROR"
            obj.requires_manual_review = True
            obj.source_attributes.setdefault("invalid_definitions", []).append(sub)
        elif lower.startswith("subnet ") and len(parts) >= 2:
            if len(parts) not in {2, 3} or (len(parts) == 3 and ":" in parts[1]):
                obj.extraction_status = "PARSE_ERROR"
                obj.requires_manual_review = True
                obj.source_attributes.setdefault("invalid_definitions", []).append(sub)
                continue
            value = None
            if ":" in parts[1] and "/" in parts[1]:
                try:
                    value = str(ipaddress.IPv6Network(parts[1], strict=False))
                    obj.address_family = "ipv6"
                except ValueError:
                    value = None
            elif len(parts) >= 3:
                value = normalize_ipv4_network(parts[1], parts[2])
                obj.address_family = "ipv4" if value else None
            if value is None:
                obj.extraction_status = "PARSE_ERROR"
                obj.requires_manual_review = True
                obj.source_attributes["invalid_subnet"] = " ".join(parts[1:])
            else:
                if defined and (obj.type, obj.value) != ("subnet", value):
                    obj.source_attributes.setdefault("conflicting_definitions", []).append(sub)
                    obj.extraction_status = "PARSE_ERROR"
                    obj.requires_manual_review = True
                elif not defined:
                    obj.type, obj.value = "subnet", value
                    defined = True
        elif lower.startswith("subnet "):
            obj.extraction_status = "PARSE_ERROR"
            obj.requires_manual_review = True
            obj.source_attributes.setdefault("invalid_definitions", []).append(sub)
        elif lower.startswith("range ") and len(parts) == 3:
            try:
                start, end = ipaddress.ip_address(parts[1]), ipaddress.ip_address(parts[2])
                if start.version != end.version or int(start) > int(end):
                    raise ValueError
                value = f"{start}-{end}"
                if defined and (obj.type, obj.value) != ("range", value):
                    obj.source_attributes.setdefault("conflicting_definitions", []).append(sub)
                    obj.extraction_status = "PARSE_ERROR"
                    obj.requires_manual_review = True
                elif not defined:
                    obj.type, obj.value = "range", value
                    obj.address_family = f"ipv{start.version}"
                    defined = True
            except ValueError:
                obj.extraction_status = "PARSE_ERROR"
                obj.requires_manual_review = True
                obj.source_attributes["invalid_range"] = " ".join(parts[1:3])
        elif lower.startswith("range "):
            obj.extraction_status = "PARSE_ERROR"
            obj.requires_manual_review = True
            obj.source_attributes.setdefault("invalid_definitions", []).append(sub)
        elif lower.startswith("fqdn "):
            values = parts[1:]
            if len(values) not in {1, 2} or len(values) == 2 and values[0].lower() not in {"v4", "v6"}:
                obj.extraction_status = "PARSE_ERROR"
                obj.requires_manual_review = True
                obj.source_attributes.setdefault("invalid_definitions", []).append(sub)
                continue
            if values and values[0].lower() in {"v4", "v6"}:
                family = values.pop(0).lower()
                obj.address_family = "ipv4" if family == "v4" else "ipv6"
                obj.source_attributes["address_family"] = obj.address_family
            if values:
                value = " ".join(values)
                if defined and (obj.type, obj.value) != ("fqdn", value):
                    obj.source_attributes.setdefault("conflicting_definitions", []).append(sub)
                    obj.extraction_status = "PARSE_ERROR"
                    obj.requires_manual_review = True
                elif not defined:
                    obj.type, obj.value = "fqdn", value
                    defined = True
        elif lower == "description" or lower.startswith("description "):
            if len(parts) < 2:
                obj.extraction_status = "PARSE_ERROR"
                obj.requires_manual_review = True
                obj.source_attributes.setdefault("invalid_definitions", []).append(sub)
                continue
            obj.description = sub.split(maxsplit=1)[1]
            _mark_explicit(obj, "description")
        elif lower.startswith("nat "):
            obj.nat_lines.append(sub)
        else:
            obj.raw_extra.setdefault("unmodeled_lines", []).append(sanitize_raw_text(sub))
    if obj.type is not None:
        _mark_explicit(obj, "type")
    if obj.value is not None:
        _mark_explicit(obj, "value")
    if obj.type is None or obj.value is None:
        obj.extraction_status = "PARSE_ERROR"
        obj.requires_manual_review = True
    elif obj.raw_extra.get("unmodeled_lines"):
        obj.extraction_status = "PARTIAL"
        obj.requires_manual_review = True
    return obj


def _validate_time_range_clock(value: str) -> bool:
    return bool(re.fullmatch(r"(?:\d|[01]\d|2[0-3]):[0-5]\d", value))


def _normalize_time_range_days(values: List[str]) -> Optional[List[str]]:
    aliases = {
        "mon": "monday", "monday": "monday", "tue": "tuesday", "tuesday": "tuesday",
        "wed": "wednesday", "wednesday": "wednesday", "thu": "thursday", "thursday": "thursday",
        "fri": "friday", "friday": "friday", "sat": "saturday", "saturday": "saturday",
        "sun": "sunday", "sunday": "sunday",
    }
    if len(values) == 1 and values[0].lower() in {"daily", "weekdays", "weekend"}:
        return [values[0].lower()]
    normalized = [aliases.get(value.lower()) for value in values]
    return normalized if normalized and all(normalized) else None


def _parse_time_range_absolute_clause(raw: str, source_order: int) -> Tuple[CiscoTimeRangeClause, Optional[str]]:
    parts = raw.split()
    clause = CiscoTimeRangeClause(clause_type="absolute", raw=raw, source_order=source_order)
    if not parts or parts[0].lower() != "absolute":
        return clause, "Malformed absolute time-range clause"
    months = {name.lower(): number for number, name in enumerate(
        ("January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"), 1
    )}
    def timestamp(tokens: List[str]) -> Optional[str]:
        if len(tokens) != 4 or not _validate_time_range_clock(tokens[0]): return None
        if not tokens[1].isdigit() or tokens[2].lower() not in months or not tokens[3].isdigit(): return None
        year = int(tokens[3])
        if not 1993 <= year <= 2035: return None
        try: date(year, months[tokens[2].lower()], int(tokens[1]))
        except ValueError: return None
        return " ".join(tokens)
    index, seen = 1, set()
    while index < len(parts):
        key = parts[index].lower()
        if key not in {"start", "end"} or key in seen: return clause, "Malformed absolute time-range clause"
        value = timestamp(parts[index + 1:index + 5])
        if value is None: return clause, f"Malformed absolute {key} value"
        setattr(clause, key, value)
        seen.add(key); index += 5
    return clause, None


def _parse_time_range_periodic_clause(raw: str, source_order: int) -> Tuple[CiscoTimeRangeClause, Optional[str]]:
    parts = raw.split()
    clause = CiscoTimeRangeClause(clause_type="periodic", raw=raw, source_order=source_order)
    if len(parts) < 5 or parts[0].lower() != "periodic":
        return clause, "Malformed periodic time-range clause"
    to_positions = [index for index, value in enumerate(parts) if value.lower() == "to"]
    to_index = to_positions[0] if len(to_positions) == 1 else -1
    if to_index < 3 or to_index == len(parts) - 1:
        return clause, "Malformed periodic time-range clause"
    start_days = _normalize_time_range_days(parts[1:to_index - 1])
    end_tokens = parts[to_index + 1:-1]
    end_days = _normalize_time_range_days(end_tokens) if end_tokens else []
    if start_days is None or end_days is None:
        return clause, "Invalid periodic day selector"
    if not _validate_time_range_clock(parts[to_index - 1]) or not _validate_time_range_clock(parts[-1]):
        return clause, "Invalid periodic clock value"
    if end_days and (len(start_days) != 1 or len(end_days) != 1):
        return clause, "Invalid periodic day range"
    clause.days, clause.end_days = start_days, end_days
    clause.start, clause.end = parts[to_index - 1], parts[-1]
    return clause, None


def parse_object_network_block(parser, lines: List[str], i: int, line: str, line_number: int, obj_name: str) -> int:
    i += 1
    block: List[str] = []
    while i < len(lines) and bool(lines[i][:1].isspace()) and not lines[i].strip().startswith("!"):
        block.append(lines[i].strip())
        i += 1
    source_context = parser._line_contexts.get(line_number)
    nat_only_block = bool(block) and all(sub.lower().startswith("nat ") for sub in block)
    existing = next(
        (
            item
            for item in parser.config.network_objects
            if item.name == obj_name and item.source_context == source_context
        ),
        None,
    ) if nat_only_block else None
    if existing is not None:
        existing.nat_lines.extend(block)
        existing.raw_lines.extend(block)
        for nat_line in block:
            parser._parse_nat_line(nat_line, line_number, owning_object=existing.name)
        return i
    obj = parser._parse_network_object(obj_name, block)
    parser.config.network_objects.append(parser._with_source_context(obj, line_number))
    if obj.extraction_status == "PARSE_ERROR":
        parser._record_diagnostic(
            line_number, line, "Network object contains malformed or incomplete address syntax",
            "object network", obj.name,
        )
    for nat_line in obj.nat_lines:
        parser._parse_nat_line(nat_line, line_number, owning_object=obj.name)
    return i


def parse_network_group_block(parser, lines: List[str], i: int, line_number: int, group_name: str) -> int:
    group = CiscoNetworkGroup(name=group_name)
    i += 1
    while i < len(lines) and bool(lines[i][:1].isspace()) and not lines[i].strip().startswith("!"):
        sub = lines[i].strip()
        sub_line_number = i + 1
        group.raw_lines.append(sub)
        parts = sub.split()
        lower = sub.lower()
        member = None
        error = None
        if lower.startswith("network-object"):
            if len(parts) == 3 and parts[1].lower() == "host":
                try:
                    address = ipaddress.ip_address(parts[2])
                    member = CiscoNetworkGroupMember(
                        type="host", value=str(address), address_family=f"ipv{address.version}",
                        raw=sub,
                    )
                except ValueError:
                    alias = parser._resolve_declared_name_alias(parts[2], sub_line_number)
                    if alias is not None:
                        member = CiscoNetworkGroupMember(
                            type="name_alias", value=parts[2], address_family=alias.address_family,
                            raw=sub,
                        )
                    else:
                        error = f"Invalid host IP: {parts[2]}"
            elif len(parts) == 3 and parts[1].lower() == "object":
                member = CiscoNetworkGroupMember(type="network_object", value=parts[2], raw=sub)
                group.members.append(parts[2])
            elif len(parts) == 2 and ":" in parts[1]:
                try:
                    network = ipaddress.IPv6Network(parts[1], strict=False)
                    member = CiscoNetworkGroupMember(
                        type="inline_network", value=str(network), address_family="ipv6",
                        raw=sub,
                    )
                except ValueError:
                    error = f"Invalid IPv6 prefix: {parts[1]}"
            elif len(parts) == 3:
                try:
                    address = ipaddress.ip_address(parts[1])
                except ValueError:
                    alias = parser._resolve_declared_name_alias(parts[1], sub_line_number)
                    if alias is None:
                        error = f"Invalid IPv4 network address: {parts[1]}"
                    elif alias.address_family != "ipv4" or ":" in parts[2]:
                        error = "IPv4/IPv6 mismatch"
                    else:
                        value = normalize_ipv4_network(alias.ip_address, parts[2])
                        if value is None:
                            error = f"Invalid IPv4 netmask: {parts[2]}"
                        else:
                            member = CiscoNetworkGroupMember(
                                type="name_alias", value=parts[1], address_family="ipv4",
                                raw=sub,
                            )
                else:
                    if address.version != 4 or ":" in parts[2]:
                        error = "IPv4/IPv6 mismatch"
                    else:
                        value = normalize_ipv4_network(parts[1], parts[2])
                        if value is None:
                            error = f"Invalid IPv4 netmask: {parts[2]}"
                        else:
                            member = CiscoNetworkGroupMember(
                                type="inline_network", value=value, address_family="ipv4",
                                raw=sub,
                            )
            else:
                error = "Invalid network-object operand count or syntax"
        elif lower.startswith("group-object"):
            if len(parts) == 2:
                member = CiscoNetworkGroupMember(type="network_group", value=parts[1], raw=sub)
                group.members.append(parts[1])
            else:
                error = "Invalid group-object operand count or syntax"
        elif lower.startswith("description "):
            group.description = sub.split(maxsplit=1)[1]
        else:
            group.extraction_status = "PARTIAL"
            group.requires_manual_review = True
            group.raw_extra.setdefault("unmodeled_lines", []).append(sanitize_raw_text(sub))
        if member is not None:
            _mark_explicit(member, "type", "value")
            if member.address_family:
                _mark_explicit(member, "address_family")
            group.member_entries.append(member)
        if error:
            group.extraction_status = "PARSE_ERROR"
            group.requires_manual_review = True
            group.review_reasons.append(error)
            group.source_attributes.setdefault("invalid_members", []).append({"raw": sub, "reason": error})
            parser._record_diagnostic(sub_line_number, sub, error, "object-group network", group.name)
        i += 1
    parser.config.network_groups.append(parser._with_source_context(group, line_number))
    return i


def parse_time_range_block(parser, lines: List[str], i: int, line: str, line_number: int, schedule_name: str) -> int:
    schedule = CiscoTimeRange(name=schedule_name)
    i += 1
    while i < len(lines) and bool(lines[i][:1].isspace()) and not lines[i].strip().startswith("!"):
        sub = lines[i].strip()
        schedule.raw_lines.append(sub)
        parts = sub.split()
        lower_parts = [part.lower() for part in parts]
        if lower_parts and lower_parts[0] == "absolute":
            clause, error = parser._parse_time_range_absolute_clause(sub, len(schedule.clauses) + 1)
            schedule.clauses.append(clause)
            if error:
                schedule.extraction_status = "PARSE_ERROR"
                schedule.requires_manual_review = True
                schedule.review_reasons.append(error)
        elif lower_parts and lower_parts[0] == "periodic":
            clause, error = parser._parse_time_range_periodic_clause(sub, len(schedule.clauses) + 1)
            schedule.clauses.append(clause)
            if error:
                schedule.extraction_status = "PARSE_ERROR"
                schedule.requires_manual_review = True
                schedule.review_reasons.append(error)
        else:
            schedule.extraction_status = "PARTIAL"
            schedule.requires_manual_review = True
            schedule.review_reasons.append(f"Unmodeled time-range clause: {sub}")
            schedule.raw_extra.setdefault("unmodeled_lines", []).append(sanitize_raw_text(sub))
        i += 1
    schedule.source_attributes["clauses"] = [item.model_dump() for item in schedule.clauses]
    parser.config.time_ranges.append(parser._with_source_context(schedule, line_number))
    if schedule.extraction_status == "PARSE_ERROR":
        parser._record_diagnostic(line_number, line, "; ".join(schedule.review_reasons), "time-range", schedule.name)
    return i
