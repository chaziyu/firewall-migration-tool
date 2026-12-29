"""Recognize bounded selector literals corroborated by the same VMS snapshot.

Corroboration establishes the representation, not policy assignment or matching
semantics. Numeric IDs and opaque payloads are handled by the caller.
"""
from collections import Counter
from ipaddress import ip_address, ip_network
import re

from .mapper import valid_ftd_hostname

_PROTOCOLS = {"6": "tcp", "17": "udp"}


def _port(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,5}", value):
        return None
    number = int(value)
    return number if 0 <= number <= 65535 else None


def _fqdn(value):
    if not isinstance(value, str) or "." not in value or len(value) > 253:
        return False
    if not valid_ftd_hostname(value) or not re.search(r"[A-Za-z]", value):
        return False
    try:
        ip_address(value)
    except ValueError:
        return True
    return False


def selector_literal_shapes(objects):
    """Index explicit object representations from this snapshot only."""
    names, ports, families = set(), set(), set()
    for (_, kind), nodes in objects.items():
        if kind == "Network":
            for node in nodes:
                for entry in node.findall("data/networks")[:256]:
                    value = entry.findtext("address")
                    if entry.findtext("format") == "fqdn" and _fqdn(value):
                        names.add(value)
                    elif entry.findtext("format") in {"ipv4", "ipv6"} and value:
                        try:
                            address = ip_address(value)
                        except ValueError:
                            continue
                        if entry.findtext("format") == f"ipv{address.version}":
                            families.add(address.version)
        elif kind in {"Service", "PortObject"}:
            path = "data/port-objects" if kind == "PortObject" else "data/service-elements"
            for node in nodes:
                for entry in node.findall(path)[:256]:
                    protocol = entry.findtext("protocol")
                    port = _port(entry.findtext("db-dst-port-range") or entry.findtext("port"))
                    if protocol in _PROTOCOLS and port is not None:
                        ports.add((protocol, port))
    return names, ports, {protocol for protocol, _ in ports}, families


def decode_selector_literal(path, value, shapes):
    """Return a typed literal only when its shape is independently observed."""
    names, ports, protocols, families = shapes
    if path in {"condition/sources", "condition/destinations"} and isinstance(value, str) and len(value) <= 49 and "%" not in value:
        try:
            if "/" in value:
                network = ip_network(value, strict=True)
                version, kind, normalized = network.version, "Network", str(network)
            else:
                address = ip_address(value)
                version, kind, normalized = address.version, "Host", str(address)
        except ValueError:
            pass
        else:
            if version in families:
                return {"status": "CORROBORATED_LITERAL_SHAPE", "literal": {"type": kind, "value": normalized}}
    if path in {"condition/sources", "condition/destinations"} and _fqdn(value) and value in names:
        return {"status": "CORROBORATED_LITERAL_SHAPE", "literal": {"type": "FQDN", "value": value}}
    if path in {"condition/source-ports", "condition/destination-ports"} and isinstance(value, str):
        match = re.fullmatch(r"(6|17)/([0-9]{1,5})", value)
        if match and (port := _port(match[2])) is not None and match[1] in protocols:
            return {"status": "CORROBORATED_LITERAL_SHAPE", "literal": {
                "type": "Service", "protocol": _PROTOCOLS[match[1]], "port": port},
                "corroboration": "SAME_VALUE" if (match[1], port) in ports else "SAME_PROTOCOL_SHAPE"}
    if isinstance(value, str) and len(value) > 256:
        return {"status": "UNVERIFIED_OPAQUE"}
    return None


def selector_encoding_summary(bindings):
    """Count occurrences without exporting unrecognized source text."""
    return dict(Counter(entry["status"] for row in bindings.values() if isinstance(row, dict)
                        for entry in row.get("entries", ()) if "status" in entry))
