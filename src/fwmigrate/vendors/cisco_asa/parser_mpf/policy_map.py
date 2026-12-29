"""Cisco ASA MPF, DHCP, management, and trustpoint parsers (policy_map)."""

from __future__ import annotations

import re
from typing import Any, List, Optional, Tuple

from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from ..model.mpf import CiscoFlowExportAction, CiscoInspectAction, CiscoInspectionPolicySection, CiscoIPSAction, CiscoMPFConnectionAction, CiscoMPFPoliceAction, CiscoPolicyMap, CiscoPolicyMapClass, CiscoTCPMap, CiscoTCPMapSetting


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


def _parse_policy_map_header(parts: List[str], line_number: int) -> Tuple[str, Optional[str], Optional[str], bool]:
    if len(parts) == 2 and parts[0].lower() == "policy-map":
        return parts[1], "layer3_4", None, False
    if len(parts) == 5 and [part.lower() for part in parts[:3]] == ["policy-map", "type", "inspect"]:
        return parts[4], "inspect", parts[3].lower(), False
    return _header_error_name("policy-map", line_number), None, None, True

def _parse_policy_map_block(self: Any, lines: List[str], index: int) -> CiscoPolicyMap:
    line = lines[index].strip()
    parts = line.split()
    name, map_type, protocol, malformed = _parse_policy_map_header(parts, index + 1)
    record = CiscoPolicyMap(
        name=name, policy_map_type=map_type, inspection_protocol=protocol,
        typed=map_type == "inspect", raw_lines=[sanitize_raw_text(line)],
        source_attributes={"raw_command": sanitize_raw_text(line), "source_line_number": index + 1},
        extraction_status="PARTIAL", requires_manual_review=True,
    )
    if malformed:
        self._mpf_parse_error(record, index + 1, line, "policy-map", "Malformed or unsupported policy-map header")

    rows = _raw_child_rows(lines, index)
    if map_type == "inspect" and not malformed:
        if not rows:
            return record
        top_indent = min(row[3] for row in rows)
        current: Optional[CiscoInspectionPolicySection] = None
        for line_number, _, child, indent in rows:
            safe = sanitize_raw_text(child)
            record.raw_lines.append(safe)
            lower = child.lower()
            if indent == top_indent:
                if lower.startswith("description "):
                    record.description = child.split(maxsplit=1)[1]
                    current = None
                    continue
                if lower == "parameters" or lower.startswith("parameters "):
                    current = CiscoInspectionPolicySection(
                        kind="parameters", header=safe, source_order=line_number,
                        raw_lines=[safe], source_attributes={"indent": indent},
                    )
                    record.inspection_sections.append(current)
                    continue
                class_match = re.fullmatch(r"class\s+(\S+)", child, re.I)
                if class_match:
                    current = CiscoInspectionPolicySection(
                        kind="class", header=safe, source_order=line_number,
                        class_name=class_match.group(1), raw_lines=[safe],
                        source_attributes={"indent": indent},
                    )
                    record.inspection_sections.append(current)
                    continue
                if lower.startswith("match "):
                    negated = bool(re.match(r"^match\s+not\s+", child, re.I))
                    expression = re.sub(r"^match\s+(?:not\s+)?", "", child, flags=re.I).strip()
                    if not expression:
                        self._mpf_parse_error(record, line_number, child, "policy-map", "Malformed typed inspection match")
                        current = None
                        continue
                    current = CiscoInspectionPolicySection(
                        kind="match", header=safe, source_order=line_number,
                        match_expression=expression, negated=negated, raw_lines=[safe],
                        source_attributes={"indent": indent},
                    )
                    record.inspection_sections.append(current)
                    continue
                current = CiscoInspectionPolicySection(
                    kind="raw", header=safe, source_order=line_number,
                    raw_lines=[safe], source_attributes={"indent": indent},
                )
                record.inspection_sections.append(current)
                self._mpf_partial(record, "Unsupported typed inspection policy child syntax")
                continue

            if current is None:
                self._mpf_partial(record, "Orphan nested inspection policy command")
                record.raw_extra.setdefault("unmodeled_lines", []).append(safe)
                continue
            current.raw_lines.append(safe)
            if current.kind == "parameters":
                current.parameters.append(safe)
                record.parameter_lines.append(safe)
            else:
                current.actions.append(safe)
        return record

    current: Optional[CiscoPolicyMapClass] = None
    for line_number, _, child, _ in rows:
        safe_child = sanitize_raw_text(child)
        record.raw_lines.append(safe_child)
        if child.lower().startswith("description ") and current is None:
            record.description = child.split(maxsplit=1)[1]
            continue
        if child.lower() == "class" or child.lower().startswith("class "):
            class_parts = child.split()
            class_name = class_parts[1] if len(class_parts) == 2 else _header_error_name("class", line_number)
            current = CiscoPolicyMapClass(
                class_name=class_name, source_order=line_number,
                raw_lines=[safe_child], extraction_status="PARTIAL",
                requires_manual_review=True, source_attributes={"raw_header": safe_child},
            )
            record.classes.append(current)
            record.class_sections.append(safe_child)
            if len(class_parts) != 2:
                self._mpf_parse_error(current, line_number, child, "policy-map", "Malformed policy-map class header")
            continue
        if current is None:
            self._mpf_partial(record, "Unsupported policy-map child syntax")
            record.raw_extra.setdefault("unmodeled_lines", []).append(safe_child)
            continue
        current.raw_lines.append(safe_child)
        self._parse_mpf_action(current, child, line_number)
    return record

def _parse_mpf_action(self: Any, section: CiscoPolicyMapClass, line: str, line_number: int) -> None:
    safe = sanitize_raw_text(line)
    stripped = line.strip()
    negated = stripped.lower().startswith("no ")
    effective = stripped[3:].strip() if negated else stripped
    parts = effective.split()
    lower = effective.lower()

    if lower == "priority":
        section.priority = not negated
        section.explicit_fields.add("priority")
        return
    if lower.startswith("flow-export "):
        if (len(parts) == 5 and [part.lower() for part in parts[:2]] == ["flow-export", "event-type"]
                and parts[2].lower() in {"all", "flow-create", "flow-denied", "flow-update", "flow-teardown"}
                and parts[3].lower() == "destination"):
            section.flow_export_actions.append(CiscoFlowExportAction(
                event_type=parts[2].lower(), destination=parts[4], negated=negated,
                source_order=line_number, raw=safe,
            ))
            section.explicit_fields.add("flow_export_actions")
        else:
            self._mpf_partial(section, "Unsupported flow-export action syntax retained")
            section.raw_extra.setdefault("unmodeled_lines", []).append(safe)
        return

    if lower.startswith("ips "):
        if len(parts) < 3 or parts[1].lower() not in {"inline", "promiscuous"} or parts[2].lower() not in {"fail-open", "fail-close"}:
            self._mpf_parse_error(section, line_number, line, "policy-map", "Malformed IPS action")
            section.raw_extra.setdefault("unmodeled_lines", []).append(safe)
            return
        sensor = parts[4] if len(parts) == 5 and parts[3].lower() == "sensor" else None
        if len(parts) > 3 and sensor is None:
            self._mpf_partial(section, "Unsupported IPS action syntax retained")
            section.raw_extra.setdefault("unmodeled_lines", []).append(safe)
            return
        section.ips_actions.append(CiscoIPSAction(
            mode=parts[1].lower(), failure_mode=parts[2].lower(), sensor=sensor,
            raw=safe, source_order=line_number,
            explicit_fields={"mode", "failure_mode", *(('sensor',) if sensor else ())},
        ))
        return

    if lower == "inspect" or lower.startswith("inspect "):
        if len(parts) < 2:
            self._mpf_parse_error(section, line_number, line, "policy-map", "Malformed inspect action: missing protocol")
            return
        protocol = parts[1].lower()
        action = CiscoInspectAction(protocol=protocol, raw=safe, source_order=line_number)
        extras = parts[2:]
        if negated:
            action.parameters.append("no")
            action.extraction_status = "PARTIAL"
            action.requires_manual_review = True
            action.review_reasons.append("Negated inspect action retained for effective-state review")
        if protocol not in _INSPECT_ENGINES:
            action.parameters.extend(extras)
            action.extraction_status = "PARTIAL"
            action.requires_manual_review = True
            action.review_reasons.append("Unknown inspect protocol retained as structured source data")
            section.inspect_actions.append(action)
            return
        if protocol == "icmp" and extras[:1] == ["error"]:
            action.parameters.append("error")
            extras = extras[1:]
        elif protocol == "h323" and extras and extras[0].lower() in {"h225", "ras"}:
            action.parameters.append(extras[0])
            extras = extras[1:]
        if extras and extras[0].lower() == "policy":
            if len(extras) < 2:
                self._mpf_parse_error(section, line_number, line, "policy-map", "Malformed inspect policy reference")
                return
            action.policy_name = extras[1]
            action.parameters.extend(extras[2:])
        elif extras and protocol in _INSPECTION_POLICY_ENGINES:
            # ASA inspect actions normally reference a policy map directly by
            # name. Preserve extra tokens rather than rejecting version-specific
            # variants.
            action.policy_name = extras[0]
            action.parameters.extend(extras[1:])
        elif extras:
            action.parameters.extend(extras)
        if action.policy_name:
            action.extraction_status = "PARTIAL"
            action.requires_manual_review = True
            action.review_reasons.append("Referenced inspection policy requires target review")
        section.inspect_actions.append(action)
        return

    if lower.startswith("set connection") or lower.startswith("no set connection"):
        action = self._parse_connection_action(section, stripped, line_number)
        section.connection_actions.append(action)
        if action.advanced_options:
            section.tcp_map = action.advanced_options
        return
    if lower.startswith("tcp-map"):
        if len(parts) == 2:
            section.tcp_map = parts[1]
        else:
            self._mpf_parse_error(section, line_number, line, "policy-map", "Malformed tcp-map reference")
        return
    if lower.startswith("police") or lower.startswith("no police"):
        section.police_actions.append(self._parse_police_action(section, stripped, line_number))
        return
    if lower == "user-statistics accounting":
        section.user_statistics_accounting = not negated
        return
    self._mpf_partial(section, "Unsupported policy-map class action syntax")
    section.raw_extra.setdefault("unmodeled_lines", []).append(safe)

def _parse_connection_action(self: Any, section: Any, line: str, line_number: int) -> CiscoMPFConnectionAction:
    safe = sanitize_raw_text(line)
    parts = line.split()
    negated = parts[:1] == ["no"]
    if negated:
        parts = parts[1:]
    action = CiscoMPFConnectionAction(raw=safe, source_order=line_number, negated=negated)
    if len(parts) < 3 or [part.lower() for part in parts[:2]] != ["set", "connection"]:
        self._mpf_parse_error(section, line_number, line, "policy-map", "Malformed set connection action")
        return action

    numeric = {
        "conn-max": "max_connections",
        "embryonic-conn-max": "max_embryonic",
        "per-client-max": "per_client_max",
        "per-client-embryonic-max": "per_client_embryonic",
        "syn-cookie-mss": "syn_cookie_mss",
    }
    position = 2
    while position < len(parts):
        key = parts[position].lower()
        if key in numeric:
            if position + 1 >= len(parts) or not parts[position + 1].isdigit():
                self._mpf_parse_error(section, line_number, line, "policy-map", f"Malformed set connection {key} value")
                action.raw_options.extend(parts[position:])
                break
            setattr(action, numeric[key], int(parts[position + 1]))
            position += 2
            continue
        if key == "random-sequence-number":
            if position + 1 >= len(parts) or parts[position + 1].lower() not in {"enable", "disable"}:
                self._mpf_parse_error(section, line_number, line, "policy-map", "Malformed random-sequence-number value")
                action.raw_options.extend(parts[position:])
                break
            action.random_sequence_number = parts[position + 1].lower()
            position += 2
            continue
        if key == "timeout":
            if position + 2 >= len(parts):
                self._mpf_parse_error(section, line_number, line, "policy-map", "Malformed set connection timeout")
                action.raw_options.extend(parts[position:])
                break
            timeout_kind, value = parts[position + 1].lower(), parts[position + 2]
            action.timeouts[timeout_kind] = value
            if timeout_kind == "embryonic":
                action.timeout_embryonic = value
            position += 3
            continue
        if key in {"advanced-options", "tcp-map"}:
            if position + 1 >= len(parts):
                self._mpf_parse_error(section, line_number, line, "policy-map", "Malformed TCP normalization map reference")
                break
            action.advanced_options = parts[position + 1]
            position += 2
            continue
        if key == "tcp-intercept":
            if position + 1 < len(parts):
                action.tcp_intercept = parts[position + 1]
                position += 2
            else:
                action.tcp_intercept = "enable"
                position += 1
            self._mpf_partial(section, "Legacy TCP intercept option retained for review")
            continue
        self._mpf_partial(section, "Unsupported set connection action syntax")
        action.review_reasons.append(f"Unsupported set connection option: {parts[position]}")
        action.raw_options.extend(parts[position:])
        break
    return action

def _parse_police_action(self: Any, section: Any, line: str, line_number: int) -> CiscoMPFPoliceAction:
    safe = sanitize_raw_text(line)
    parts = line.split()
    negated = parts[:1] == ["no"]
    if negated:
        parts = parts[1:]
    action = CiscoMPFPoliceAction(raw=safe, source_order=line_number, negated=negated)
    if not parts or parts[0].lower() != "police":
        self._mpf_parse_error(section, line_number, line, "policy-map", "Malformed police action")
        return action
    values = parts[1:]
    if values and values[0].lower() in {"input", "output"}:
        action.direction = values.pop(0).lower()
    if values and values[0].lower() == "rate":
        values.pop(0)
    if not values or not values[0].isdigit():
        self._mpf_parse_error(section, line_number, line, "policy-map", "Malformed police rate")
        action.raw_options = values
        return action
    action.rate = int(values.pop(0))
    if values and values[0].lower() == "burst":
        values.pop(0)
    if values and values[0].isdigit():
        action.burst = int(values.pop(0))
    while values:
        key = values.pop(0).lower()
        if key in {"conform-action", "exceed-action"} and values:
            value = values.pop(0)
            if key == "conform-action":
                action.conform_action = value
            else:
                action.exceed_action = value
            continue
        action.raw_options.append(key)
        self._mpf_partial(section, "Unsupported police action modifier")
    return action

def _parse_tcp_map_block(self: Any, lines: List[str], index: int) -> CiscoTCPMap:
    line = lines[index].strip()
    parts = line.split()
    name = parts[1] if len(parts) == 2 and parts[0].lower() == "tcp-map" else _header_error_name("tcp-map", index + 1)
    record = CiscoTCPMap(
        name=name, raw_lines=[sanitize_raw_text(line)],
        source_attributes={"raw_command": sanitize_raw_text(line), "source_line_number": index + 1},
        extraction_status="PARTIAL", requires_manual_review=True,
    )
    if len(parts) != 2:
        self._mpf_parse_error(record, index + 1, line, "tcp-map", "Malformed tcp-map header")
    for line_number, _, child, _ in _raw_child_rows(lines, index):
        safe = sanitize_raw_text(child)
        record.raw_lines.append(safe)
        tokens = child.split()
        negated = tokens[:1] == ["no"]
        if negated:
            tokens = tokens[1:]
        if not tokens:
            self._mpf_parse_error(record, line_number, child, "tcp-map", "Malformed tcp-map child")
            continue
        key, values = tokens[0].lower(), tokens[1:]
        supported = key in _TCP_MAP_KNOWN
        entry = CiscoTCPMapSetting(
            key=key, values=values, negated=negated, raw=safe,
            source_order=line_number, supported=supported,
        )
        record.setting_entries.append(entry)
        record.setting_history.setdefault(key, []).append(safe)
        if key == "queue-limit" and not negated:
            if len(values) != 1 or not values[0].isdigit():
                self._mpf_parse_error(record, line_number, child, "tcp-map", "Malformed tcp-map queue-limit")
            else:
                record.settings[key] = int(values[0])
            continue
        if negated:
            record.settings[key] = False
        elif not values:
            record.settings[key] = True
        elif len(values) == 1:
            record.settings[key] = values[0]
        else:
            record.settings[key] = list(values)
        if not supported:
            self._mpf_partial(record, "Unsupported tcp-map child syntax retained as structured raw setting")
            record.raw_extra.setdefault("unmodeled_lines", []).append(safe)
    return record
