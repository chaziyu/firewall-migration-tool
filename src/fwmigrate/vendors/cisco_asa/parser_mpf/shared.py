"""Cisco ASA MPF, DHCP, management, and trustpoint parsers (shared)."""

from __future__ import annotations

import ipaddress
from typing import List, Optional, Tuple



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



def _line_indent(raw: str) -> int:
    return len(raw) - len(raw.lstrip(" \t"))

def _raw_child_rows(lines: List[str], start: int) -> List[Tuple[int, str, str, int]]:
    rows: List[Tuple[int, str, str, int]] = []
    index = start + 1
    while index < len(lines):
        raw = lines[index]
        stripped = raw.strip()
        if not stripped:
            break
        if stripped.startswith(("!", ":")):
            break
        if not raw[:1].isspace():
            break
        rows.append((index + 1, raw, stripped, _line_indent(raw)))
        index += 1
    return rows

def _header_error_name(prefix: str, line_number: int) -> str:
    return f"{prefix}-invalid-line-{line_number}"

def _extract_explicit_interface(values: List[str]) -> Tuple[List[str], Optional[str], bool]:
    lowered = [value.lower() for value in values]
    if "interface" not in lowered:
        return list(values), None, False
    pos = lowered.index("interface")
    if pos + 1 >= len(values):
        return list(values), None, True
    interface = values[pos + 1]
    return values[:pos] + values[pos + 2 :], interface, False

def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
