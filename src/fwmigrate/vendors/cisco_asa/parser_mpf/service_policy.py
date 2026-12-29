"""Cisco ASA MPF, DHCP, management, and trustpoint parsers (service_policy)."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, List

from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from ..model.dhcp import CiscoDHCPGlobalSettings, CiscoDHCPOption, CiscoDHCPReservation
from ..model.management import CiscoConnectionControl, CiscoManagementAccessRule
from ..model.mpf import CiscoServicePolicy
from ..model.vpn import CiscoTrustpointRecord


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
    _extract_explicit_interface,
    _header_error_name,
    _is_ip,
)


def _parse_service_policy_line(self: Any, line: str, line_number: int) -> CiscoServicePolicy:
    safe = sanitize_raw_text(line)
    parts = line.split()
    negated = parts[:1] == ["no"]
    if negated:
        parts = parts[1:]
    if not parts or parts[0].lower() != "service-policy":
        return CiscoServicePolicy(
            name=_header_error_name("service-policy", line_number), raw_lines=[safe],
            source_order=line_number, extraction_status="PARSE_ERROR", requires_manual_review=True,
            review_reasons=["Malformed service-policy command"],
        )
    policy_name = parts[1] if len(parts) > 1 else None
    remainder = parts[2:]
    fail_close = False
    if remainder and remainder[-1].lower() == "fail-close":
        fail_close = True
        remainder = remainder[:-1]
    scope = None
    interface = None
    if remainder == ["global"]:
        scope = "global"
    elif len(remainder) == 2 and remainder[0].lower() == "interface":
        scope, interface = "interface", remainder[1]
    record = CiscoServicePolicy(
        name=policy_name or _header_error_name("service-policy", line_number),
        policy_name=policy_name, attachment=scope, scope=scope,
        global_attachment=scope == "global", interface=interface,
        enabled=not negated, negated=negated, fail_close=fail_close,
        source_order=line_number, raw_lines=[safe],
        source_attributes={"raw_command": safe, "negated": negated},
        extraction_status="PARTIAL", requires_manual_review=False,
    )
    if not policy_name:
        self._mpf_parse_error(record, line_number, line, "service-policy", "Malformed service-policy: missing policy name")
    elif scope is None:
        self._mpf_parse_error(record, line_number, line, "service-policy", "Malformed or unsupported service-policy attachment")
    return record

def _parse_threat_detection(self: Any, line: str, line_number: int) -> CiscoConnectionControl:
    parts = line.split()
    negated = parts[:1] == ["no"]
    if negated:
        parts = parts[1:]
    item = CiscoConnectionControl(
        name=f"threat-detection:{line_number}", setting="threat-detection",
        control_type="threat_detection", raw_lines=[sanitize_raw_text(line)],
        source_order=line_number, source_attributes={"raw_command": sanitize_raw_text(line), "negated": negated},
        extraction_status="PARTIAL", requires_manual_review=False,
        negated=negated, enabled=not negated,
    )
    if len(parts) < 2 or parts[0].lower() != "threat-detection":
        item.extraction_status = "PARSE_ERROR"
        item.requires_manual_review = True
        item.review_reasons.append("Malformed threat-detection command")
        self._record_diagnostic(line_number, line, "Malformed threat-detection command", "threat-detection")
        return item
    item.threat_detection_type = parts[1].lower()
    params = parts[2:]
    item.raw_parameters = list(params)
    item.values = list(params)

    if item.threat_detection_type == "rate":
        allowed = {"average-rate", "burst-rate", "interval"}
        pos = 0
        while pos < len(params):
            key = params[pos].lower()
            if key not in allowed or pos + 1 >= len(params):
                item.requires_manual_review = True
                item.review_reasons.append("Unsupported threat-detection rate parameter")
                break
            value = params[pos + 1]
            if not value.isdigit():
                item.extraction_status = "PARSE_ERROR"
                item.requires_manual_review = True
                item.review_reasons.append(f"Threat-detection {key} must be numeric")
                self._record_diagnostic(line_number, line, f"Malformed threat-detection {key}", "threat-detection")
                break
            numeric = int(value)
            if key == "average-rate": item.average_rate = item.rate = numeric
            elif key == "burst-rate": item.burst_rate = item.burst = numeric
            else: item.source_attributes["interval"] = numeric
            pos += 2
        return item
    if item.threat_detection_type == "statistics":
        if params and params[0].lower() in {"access-list", "host", "port", "protocol", "tcp-intercept"}:
            item.statistics_target = params.pop(0).lower()
        pos = 0
        allowed = {"number-of-rate", "rate-interval", "burst-rate", "average-rate"}
        while pos < len(params):
            key = params[pos].lower()
            if key not in allowed or pos + 1 >= len(params):
                item.requires_manual_review = True
                item.review_reasons.append("Unsupported threat-detection statistics parameter")
                break
            value = params[pos + 1]
            if not value.isdigit():
                item.extraction_status = "PARSE_ERROR"
                item.requires_manual_review = True
                item.review_reasons.append(f"Threat-detection {key} must be numeric")
                self._record_diagnostic(line_number, line, f"Malformed threat-detection {key}", "threat-detection")
                break
            numeric = int(value)
            if key == "number-of-rate":
                item.number_of_rate = numeric
            elif key == "rate-interval":
                item.rate_interval = numeric
            elif key == "burst-rate":
                item.burst_rate = numeric
                item.burst = numeric
            elif key == "average-rate":
                item.average_rate = numeric
                item.rate = numeric
            pos += 2
        return item
    if item.threat_detection_type in {"basic-threat", "scanning-threat"}:
        # These families have additional version-specific forms. Their explicit
        # state is typed here and the remaining tokens are preserved verbatim.
        if params:
            item.requires_manual_review = True
            item.review_reasons.append("Threat-detection family has preserved version-specific parameters")
        return item
    item.requires_manual_review = True
    item.review_reasons.append("Threat-detection variant preserved without semantic coercion")
    return item

def _parse_dhcpd_command(self: Any, line: str, line_number: int) -> None:
    safe = sanitize_raw_text(line)
    parts = line.split()
    negated = parts[:1] == ["no"]
    if negated:
        parts = parts[1:]
    if len(parts) < 2 or parts[0].lower() != "dhcpd":
        self._record_diagnostic(line_number, line, "Malformed DHCP command", "dhcpd")
        return
    command = parts[1].lower()
    values, explicit_interface, malformed_interface = _extract_explicit_interface(parts[2:])
    if malformed_interface:
        self._record_diagnostic(line_number, line, "Malformed DHCP interface clause", "dhcpd")

    interface = explicit_interface
    # Command families have different ASA grammars. Address and enable use a
    # trailing interface name; DNS/domain can use an explicit `interface NAME`
    # clause and must not guess an interface from an arbitrary final token.
    if command == "address" and interface is None and len(values) >= 2:
        interface = values[-1]
        values = values[:-1]
    elif command == "enable" and interface is None and values:
        interface = values[0]
        values = values[1:]

    if command == "reserve-address" and len(values) == 3:
        interface = values[2]
    elif command == "auto_config" and interface is None and len(values) >= 3:
        marker = next((index for index, value in enumerate(values) if value.lower() == "interface"), None)
        if marker is not None and marker + 1 < len(values):
            interface = values[marker + 1]

    global_scope = interface is None and command in {
        "dns", "domain", "lease", "option", "ping_timeout", "wins", "auto_config", "update",
    }
    if not global_scope and interface is None:
        self._record_diagnostic(line_number, line, "DHCP command requires an explicit interface", "dhcpd")
        self._record_unsupported(line_number, line, "DHCP command scope is not explicit")
        return
    if global_scope:
        context = self._line_contexts.get(line_number)
        item = next((record for record in self.config.dhcp_global_settings if record.source_context == context), None)
        if item is None:
            item = CiscoDHCPGlobalSettings(name="dhcpd:global", source_order=line_number,
                                           source_attributes={"scope": "global"})
            self.config.dhcp_global_settings.append(self._with_source_context(item, line_number))
    else:
        item = self._dhcp_server(interface, line_number)
    item.raw_lines.append(safe)
    item.source_attributes.setdefault("raw_commands", []).append(safe)
    item.source_attributes.setdefault("command_history", []).append({"line": line_number, "negated": negated, "command": command})

    if command == "address":
        pool_expression = "".join(values) if len(values) == 3 and values[1] == "-" else (values[0] if len(values) == 1 else "")
        if negated:
            item.pool = item.pool_start = item.pool_end = None
            item.explicit_fields.add("pool")
            return
        if "-" not in pool_expression:
            item.extraction_status = "PARSE_ERROR"
            item.requires_manual_review = True
            item.review_reasons.append("Malformed DHCP address pool")
            self._record_diagnostic(line_number, line, "Malformed DHCP address pool", "dhcpd")
            return
        start, end = pool_expression.split("-", 1)
        try:
            start_ip, end_ip = ipaddress.ip_address(start), ipaddress.ip_address(end)
            valid = start_ip.version == 4 and end_ip.version == 4 and start_ip <= end_ip
        except ValueError:
            valid = False
        if not valid:
            item.extraction_status = "PARSE_ERROR"
            item.requires_manual_review = True
            item.review_reasons.append("Invalid or reversed DHCP address pool")
            self._record_diagnostic(line_number, line, "Invalid or reversed DHCP address pool", "dhcpd")
            return
        item.pool = pool_expression
        item.pool_start, item.pool_end = start, end
        item.explicit_fields.update({"pool", "pool_start", "pool_end"})
        return
    if command == "enable":
        item.interface = interface or item.interface
        item.enabled = not negated
        item.explicit_fields.add("enabled")
        if not interface:
            item.extraction_status = "PARSE_ERROR"
            item.requires_manual_review = True
            self._record_diagnostic(line_number, line, "DHCP enable requires an interface", "dhcpd")
        return
    if command == "dns":
        if negated:
            item.dns_servers = []
            item.explicit_fields.add("dns_servers")
            return
        if not values:
            item.extraction_status = "PARSE_ERROR"
            item.requires_manual_review = True
            self._record_diagnostic(line_number, line, "Malformed DHCP DNS server", "dhcpd")
            return
        parsed: List[str] = []
        for value in values:
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                item.extraction_status = "PARSE_ERROR"
                item.requires_manual_review = True
                item.review_reasons.append(f"Invalid DHCP DNS server: {value}")
                self._record_diagnostic(line_number, line, "Malformed DHCP DNS server", "dhcpd")
                continue
            parsed.append(str(address))
        item.dns_servers.extend(value for value in parsed if value not in item.dns_servers)
        item.explicit_fields.add("dns_servers")
        return
    if command == "domain":
        if negated:
            item.domain_name = None
            item.explicit_fields.add("domain_name")
        elif values:
            item.domain_name = " ".join(values)
            item.explicit_fields.add("domain_name")
        else:
            item.extraction_status = "PARSE_ERROR"
            item.requires_manual_review = True
            self._record_diagnostic(line_number, line, "Malformed DHCP domain", "dhcpd")
        return
    if command == "lease":
        if negated:
            item.lease_seconds = None
            item.explicit_fields.add("lease_seconds")
        elif len(values) == 1 and values[0].isdigit():
            item.lease_seconds = int(values[0])
            item.explicit_fields.add("lease_seconds")
        else:
            item.extraction_status = "PARSE_ERROR"
            item.requires_manual_review = True
            self._record_diagnostic(line_number, line, "Malformed DHCP lease", "dhcpd")
        return
    if command == "option" and len(values) >= 2:
        typed = values[1].lower() in {"ascii", "hex", "ip"}
        option_type = values[1].lower() if typed else None
        option_value = " ".join(values[2:] if typed else values[1:])
        item.options.append(CiscoDHCPOption(
            code=values[0], value=option_value, value_type=option_type,
            encoding="hex" if option_type == "hex" else None, raw=safe, source_order=line_number,
            explicit_fields={"code", "value", *(('value_type',) if option_type else ()), *(('encoding',) if option_type == "hex" else ())},
        ))
        item.explicit_fields.add("options")
        return
    if command == "wins":
        if negated:
            item.wins_servers = []
            item.explicit_fields.add("wins_servers")
        elif values and all(_is_ip(value) for value in values):
            item.wins_servers.extend(value for value in values if value not in item.wins_servers)
            item.explicit_fields.add("wins_servers")
        else:
            self._record_diagnostic(line_number, line, "Malformed DHCP WINS server", "dhcpd")
        return
    if command == "ping_timeout":
        if negated:
            item.ping_timeout = None
            item.explicit_fields.add("ping_timeout")
        elif len(values) == 1 and values[0].isdigit():
            item.ping_timeout = int(values[0])
            item.explicit_fields.add("ping_timeout")
        else:
            self._record_diagnostic(line_number, line, "Malformed DHCP ping timeout", "dhcpd")
        return
    if command == "reserve-address":
        if len(values) != 3:
            self._record_diagnostic(line_number, line, "Malformed DHCP reservation", "dhcpd")
            return
        address, mac, reservation_interface = values
        try:
            ipaddress.IPv4Address(address)
            valid_mac = bool(re.fullmatch(r"(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}|[0-9a-fA-F]{4}(?:\.[0-9a-fA-F]{4}){2}", mac))
        except ValueError:
            valid_mac = False
        if not valid_mac:
            self._record_diagnostic(line_number, line, "Malformed DHCP reservation IP or MAC", "dhcpd")
            return
        item.reservations.append(CiscoDHCPReservation(
            ip=address, mac=mac, interface=reservation_interface, source_order=line_number,
            explicit_fields={"ip", "mac", "interface"},
        ))
        return
    if command == "auto_config":
        if not values:
            item.extraction_status = "PARSE_ERROR"
            item.requires_manual_review = True
            item.review_reasons.append("DHCP auto_config requires a client interface")
            self._record_diagnostic(line_number, line, "Malformed DHCP auto_config command", "dhcpd")
            return
        item.auto_config = " ".join(values) if values else ""
        item.explicit_fields.add("auto_config")
        return
    if command == "update" and values[:1] and values[0].lower() == "dns":
        item.dns_update = None if negated else " ".join(values[1:]) if len(values) > 1 else "enabled"
        item.explicit_fields.add("dns_update")
        return
    item.requires_manual_review = True
    item.review_reasons.append("Unsupported DHCP command retained")
    item.raw_extra.setdefault("unmodeled_lines", []).append(safe)

def _parse_management_command(self: Any, line: str, line_number: int) -> None:
    if self._parse_observability_negation(line, line_number):
        return
    safe = sanitize_raw_text(line)
    parts = line.split()
    negated = parts[:1] == ["no"]
    effective_parts = parts[1:] if negated else parts
    effective_lower = " ".join(effective_parts).lower()

    if effective_lower.startswith("http server"):
        self._legacy_management(line)
        http = self._ensure_http_server(line_number)
        http.raw_lines.append(safe)
        http.source_order = http.source_order or line_number
        if len(effective_parts) >= 3 and effective_parts[:3] == ["http", "server", "enable"]:
            http.enabled = not negated
            if len(effective_parts) == 4:
                if effective_parts[3].isdigit() and 1 <= int(effective_parts[3]) <= 65535:
                    http.port = int(effective_parts[3])
                else:
                    http.extraction_status = "PARSE_ERROR"
                    http.requires_manual_review = True
                    http.review_reasons.append("Invalid HTTP server port")
                    self._record_diagnostic(line_number, line, "Invalid HTTP server port", "http")
            elif len(effective_parts) > 4:
                http.extraction_status = "PARSE_ERROR"
                http.requires_manual_review = True
                self._record_diagnostic(line_number, line, "Malformed HTTP server enable command", "http")
            return
        if len(effective_parts) >= 3 and effective_parts[:3] in (["http", "server", "idle-timeout"], ["http", "server", "session-timeout"]):
            field = "idle_timeout" if effective_parts[2] == "idle-timeout" else "session_timeout"
            if negated:
                setattr(http, field, None)
            elif len(effective_parts) == 4 and effective_parts[3].isdigit():
                setattr(http, field, int(effective_parts[3]))
            else:
                http.extraction_status = "PARSE_ERROR"
                http.requires_manual_review = True
                self._record_diagnostic(line_number, line, f"Malformed HTTP server {effective_parts[2]}", "http")
            return
        http.requires_manual_review = True
        http.review_reasons.append("Unsupported HTTP server setting retained")
        return

    command = effective_parts[0].lower() if effective_parts else ""
    if command in {"ssh", "http", "telnet"} and len(effective_parts) >= 3:
        # Keep protocol-wide settings such as `ssh timeout` separate from source
        # access rules.
        if effective_parts[1].lower() in {"timeout", "version", "key-exchange", "cipher", "authentication"}:
            if negated:
                from ..model.management import CiscoManagementSetting
                record = CiscoManagementSetting(
                    name=f"{command}:{line_number}", setting=f"{command} {effective_parts[1].lower()}",
                    negated=True, enabled=False, values=effective_parts[2:],
                    raw_line=safe, raw_lines=[safe], source_order=line_number,
                    extraction_status="PARTIAL", source_attributes={"raw_command": safe},
                )
                self.config.management_settings.append(self._with_source_context(record, line_number))
                return
            return self._parse_management_command_base(line, line_number)
        if ":" in effective_parts[1] and "/" in effective_parts[1] and len(effective_parts) == 3:
            try:
                network = ipaddress.ip_network(effective_parts[1], strict=False)
            except ValueError:
                network = None
            item = CiscoManagementAccessRule(
                name=f"{command}:{line_number}", protocol=command,
                source=effective_parts[1], mask_or_prefix=str(network.prefixlen) if network else None,
                interface=effective_parts[2], address_family="ipv6", negated=negated,
                raw_line=safe, raw_lines=[safe], source_order=line_number,
                source_attributes={"raw_command": safe, "negated": negated},
            )
            if network is None or network.version != 6:
                item.extraction_status = "PARSE_ERROR"
                item.requires_manual_review = True
                item.review_reasons.append("Invalid management IPv6 prefix")
                self._record_diagnostic(line_number, line, "Invalid management IPv6 prefix", command)
            self.config.management_access_rules.append(item)
            self._legacy_management(line)
            return
        if negated:
            before = len(self.config.management_access_rules)
            legacy_before = len(self.config.management_settings)
            self._parse_management_command_base(" ".join(effective_parts), line_number)
            if len(self.config.management_access_rules) > before:
                rule = self.config.management_access_rules[-1]
                rule.negated = True
                rule.raw_line, rule.raw_lines = safe, [safe]
                rule.source_attributes.update(raw_command=safe, negated=True)
            if len(self.config.management_settings) > legacy_before:
                legacy = self.config.management_settings[-1]
                legacy.raw_line, legacy.raw_lines = safe, [safe]
                legacy.source_attributes["raw_command"] = safe
            return
    return self._parse_management_command_base(line, line_number)

def _parse_trustpoint_block(self: Any, lines: List[str], index: int) -> int:
    line = lines[index].strip()
    match = re.fullmatch(r"crypto\s+ca\s+trustpoint\s+(\S+)", line, re.I)
    if not match:
        return index + 1
    record = CiscoTrustpointRecord(
        name=match.group(1), source_context=self._line_contexts.get(index + 1), source_order=index + 1,
        raw_lines=[sanitize_raw_text(line)], source_attributes={"raw_command": sanitize_raw_text(line)},
    )
    cursor = index + 1
    while cursor < len(lines) and lines[cursor][:1].isspace() and lines[cursor].strip() and not lines[cursor].strip().startswith("!"):
        child = lines[cursor].strip()
        tokens = child.split()
        if not tokens:
            cursor += 1
            continue
        key = tokens[0].lower()
        if key in {"password", "key", "pin", "private-key"}:
            record.source_attributes["secret_present"] = True
            record.raw_lines.append(f"{key} <redacted>")
        else:
            safe = sanitize_raw_text(child)
            record.raw_lines.append(safe)
            values = tokens[1:]
            if key == "enrollment": record.enrollment = " ".join(values)
            elif key == "subject-name": record.subject_name = " ".join(values)
            elif key == "fqdn" and values:
                record.fqdn = None if [v.lower() for v in values] == ["none"] else " ".join(values)
                record.source_attributes["fqdn"] = " ".join(values)
            elif key in {"keypair", "keypair-reference"} and values: record.keypair_reference = values[0]
            elif key == "revocation-check": record.revocation_check = values
            elif key.startswith("validation"): record.validation_settings.append(safe)
            elif key.startswith("crl"): record.crl_settings.append(safe)
            elif key.startswith("ocsp"): record.ocsp_settings.append(safe)
            else: record.raw_extra.setdefault("unmodeled_lines", []).append(safe)
        cursor += 1
    self.config.trustpoint_records.append(record)
    if record.name not in self.config.trustpoints:
        self.config.trustpoints.append(record.name)
    return cursor
