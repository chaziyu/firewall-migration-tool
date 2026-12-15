"""Cisco ASA MPF, DHCP, management, and trustpoint parsers (class_map)."""

from __future__ import annotations

import re
from typing import Any, List, Optional, Tuple

from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from ..model.mpf import CiscoClassMap, CiscoClassMapMatch


# Current ASA inspection engines plus long-standing engines that still appear in
# running configurations.  Extraction support is intentionally broader than
# target-platform support.
_INSPECT_ENGINES = {
    "ctiqbe", "dcerpc", "diameter", "dns", "esmtp", "ftp", "gtp", "h323",
    "http", "icmp", "icmp-error", "ils", "im", "ip-options", "ipsec-pass-thru",
    "ipv6", "lisp", "m3ua", "mgcp", "netbios", "pptp", "radius-accounting",
    "rsh", "rtsp", "scansafe", "sctp", "sip", "skinny", "snmp", "sqlnet",
    "sunrpc", "tftp", "waas", "xdmcp",
}

# Inspection engines whose inspect action can reference a separately defined
# inspection policy map.  Unknown/legacy parameters are still retained.
_INSPECTION_POLICY_ENGINES = {
    "dcerpc", "diameter", "dns", "esmtp", "ftp", "gtp", "h323", "http", "im",
    "ip-options", "ipsec-pass-thru", "ipv6", "lisp", "m3ua", "mgcp", "netbios",
    "radius-accounting", "rtsp", "scansafe", "sctp", "sip", "skinny", "snmp",
}

_TCP_MAP_KNOWN = {
    "checksum-verification", "exceed-mss", "invalid-ack", "queue-limit",
    "reserved-bits", "sequence-past-window", "syn-data", "tcp-options",
    "ttl-evasion-protection", "urgent-flag", "window-variation",
}


from .shared import (
    _header_error_name,
    _raw_child_rows,
)


def _parse_class_map_header(parts: List[str], line_number: int) -> Tuple[str, Optional[str], Optional[str], Optional[str], bool]:
    """Return (name, class_map_type, protocol, mode, malformed)."""
    if len(parts) == 2 and parts[0].lower() == "class-map":
        return parts[1], "layer3_4", None, None, False
    if len(parts) == 3 and parts[0].lower() == "class-map" and parts[1].lower() in {"match-any", "match-all"}:
        return parts[2], "layer3_4", None, parts[1].lower(), False
    if len(parts) >= 4 and [part.lower() for part in parts[:2]] == ["class-map", "type"]:
        map_type = parts[2].lower()
        if map_type == "inspect":
            # class-map type inspect <application> [match-all|match-any] <name>
            if len(parts) == 5:
                return parts[4], "inspect", parts[3].lower(), "match-all", False
            if len(parts) == 6 and parts[4].lower() in {"match-all", "match-any"}:
                return parts[5], "inspect", parts[3].lower(), parts[4].lower(), False
            return _header_error_name("class-map", line_number), "inspect", parts[3].lower() if len(parts) > 3 else None, None, True
        if map_type == "management":
            # class-map type management <name>
            if len(parts) == 4:
                return parts[3], "management", None, None, False
            return _header_error_name("class-map", line_number), "management", None, None, True
        if map_type == "regex":
            # class-map type regex [match-any] <name>
            if len(parts) == 4:
                return parts[3], "regex", None, None, False
            if len(parts) == 5 and parts[3].lower() in {"match-any", "match-all"}:
                return parts[4], "regex", None, parts[3].lower(), False
            return _header_error_name("class-map", line_number), "regex", None, None, True
        # Preserve an unknown typed header without guessing its name.
        return _header_error_name("class-map", line_number), map_type, None, None, True
    return _header_error_name("class-map", line_number), None, None, None, True

def _parse_class_map_block(self: Any, lines: List[str], index: int) -> CiscoClassMap:
    line = lines[index].strip()
    parts = line.split()
    name, map_type, protocol, mode, malformed = _parse_class_map_header(parts, index + 1)
    record = CiscoClassMap(
        name=name,
        class_map_type=map_type,
        inspection_protocol=protocol,
        typed=map_type not in {None, "layer3_4"},
        match_type=mode,
        match_any=(mode == "match-any") if mode else None,
        match_all=(mode == "match-all") if mode else None,
        raw_lines=[sanitize_raw_text(line)],
        source_attributes={"raw_command": sanitize_raw_text(line), "source_line_number": index + 1},
        extraction_status="PARTIAL",
        requires_manual_review=True,
    )
    if malformed:
        self._mpf_parse_error(record, index + 1, line, "class-map", "Malformed or unsupported class-map header")

    for line_number, _, child, _ in _raw_child_rows(lines, index):
        safe_child = sanitize_raw_text(child)
        record.raw_lines.append(safe_child)
        lower = child.lower()
        if lower.startswith("description "):
            record.description = child.split(maxsplit=1)[1]
            continue
        if not lower.startswith("match"):
            self._mpf_partial(record, "Unsupported class-map child syntax")
            record.raw_extra.setdefault("unmodeled_lines", []).append(safe_child)
            continue

        record.match_lines.append(safe_child)
        if re.fullmatch(r"match(?:\s+(?:access-list|protocol|port|class-map))?\s*", child, re.I):
            self._mpf_parse_error(record, line_number, child, "class-map", "Malformed class-map match syntax")
            continue
        negated = bool(re.match(r"^match\s+not\s+", child, re.I))
        expression = re.sub(r"^match\s+(?:not\s+)?", "", child, flags=re.I).strip()
        if not expression:
            self._mpf_parse_error(record, line_number, child, "class-map", "Malformed class-map match syntax")
            continue

        match = re.fullmatch(r"access-list\s+(\S+)", expression, re.I)
        if match and not negated:
            record.matches.append(CiscoClassMapMatch(
                match_type="access_list", value=match.group(1), acl_name=match.group(1),
                raw=safe_child, source_order=line_number, expression=expression.split(),
            ))
            continue
        if expression.lower() == "any" and not negated:
            record.matches.append(CiscoClassMapMatch(
                match_type="any", raw=safe_child, source_order=line_number, expression=["any"],
            ))
            continue
        if expression.lower() == "default-inspection-traffic" and not negated:
            record.matches.append(CiscoClassMapMatch(
                match_type="default_inspection_traffic", value="default-inspection-traffic",
                raw=safe_child, source_order=line_number, expression=["default-inspection-traffic"],
            ))
            continue
        match = re.fullmatch(r"protocol\s+(\S+)", expression, re.I)
        if match and not negated:
            record.matches.append(CiscoClassMapMatch(
                match_type="protocol", value=match.group(1), protocol=match.group(1),
                raw=safe_child, source_order=line_number, expression=expression.split(),
            ))
            continue
        match = re.fullmatch(r"port\s+(tcp|udp|sctp)\s+(.+)", expression, re.I)
        if not match:
            match = re.fullmatch(r"(tcp|udp|sctp)\s+(.+)", expression, re.I)
        if match and not negated:
            record.matches.append(CiscoClassMapMatch(
                match_type="port", value=match.group(2), protocol=match.group(1).lower(),
                port=match.group(2), raw=safe_child, source_order=line_number,
                expression=expression.split(),
            ))
            continue
        match = re.fullmatch(r"class-map\s+(\S+)", expression, re.I)
        if match:
            record.matches.append(CiscoClassMapMatch(
                match_type="class_map", value=match.group(1), class_map_name=match.group(1),
                negated=negated, raw=safe_child, source_order=line_number,
                expression=expression.split(),
            ))
            self._mpf_partial(record, "Nested class-map reference requires feature validation")
            continue
        if record.class_map_type in {"inspect", "regex"}:
            # Inspection and regex class maps intentionally retain their
            # application-specific expression instead of coercing it to a L3/4 match.
            record.matches.append(CiscoClassMapMatch(
                match_type="inspection" if record.class_map_type == "inspect" else "regex",
                value=expression, negated=negated, inspection_expression=expression,
                raw=safe_child, source_order=line_number, expression=expression.split(),
            ))
            continue

        self._mpf_partial(record, "Unsupported class-map match syntax")
        record.raw_extra.setdefault("unmodeled_lines", []).append(safe_child)
    return record
