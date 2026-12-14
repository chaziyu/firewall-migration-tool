"""Cisco ASA object, alias, and time-range parser handlers."""

from __future__ import annotations

import ipaddress
import re
from datetime import date
from typing import List, Optional, Tuple

from fwmigrate.extraction.sanitize import sanitize_raw_text
from fwmigrate.vendors.cisco_asa.model.address import CiscoNameAlias, CiscoNetworkObject
from fwmigrate.vendors.cisco_asa.model.schedule import CiscoTimeRangeClause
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
