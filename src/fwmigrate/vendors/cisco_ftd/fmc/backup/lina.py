"""Limited, explicitly selected archived LINA evidence.

The original running-config member has not been established across FMC versions.
This adapter never assumes an arbitrary CLI-like member is authoritative.
"""
from __future__ import annotations

import re
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from pathlib import Path

from fwmigrate.collection.contracts import CollectionError
from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from ...cli.parser import CiscoFTDParser
from .lina_nat import add_lina_nat
from .lina_objects import add_lina_objects
from .lina_system import add_system_evidence

_INTERFACE = re.compile(r"interface [A-Za-z0-9][A-Za-z0-9/_.:-]{0,127}", re.I)
_CHILD = re.compile(
    r"(?:nameif [A-Za-z0-9_.:-]{1,128}|security-level [0-9]{1,3}|"
    r"(?:no )?management-only|(?:no )?shutdown|vlan [0-9]{1,4}|"
    r"channel-group [0-9]{1,4}(?: mode (?:active|passive|on))?|"
    r"bridge-group [0-9]{1,4}|mtu [0-9]{1,6})", re.I
)
_TOKEN = re.compile(r"[A-Za-z0-9_.:-]{1,128}")


def _valid_ipv4_address(line: str) -> bool:
    parts = line.split()
    if len(parts) not in (4, 6) or parts[:2] != ["ip", "address"]:
        return False
    if len(parts) == 6 and parts[4] != "standby":
        return False
    try:
        IPv4Address(parts[2])
        IPv4Network("0.0.0.0/" + parts[3])
        if len(parts) == 6:
            IPv4Address(parts[5])
    except ValueError:
        return False
    return True


def _valid_ipv6_address(line: str) -> bool:
    parts = line.split()
    if len(parts) != 3 or parts[:2] != ["ipv6", "address"] or "/" not in parts[2]:
        return False
    try:
        IPv6Network(parts[2], strict=False)
    except ValueError:
        return False
    return True


def _valid_route(line: str) -> bool:
    parts = line.split()
    try:
        if len(parts) in (5, 6) and parts[0] == "route" and _TOKEN.fullmatch(parts[1]):
            IPv4Network(parts[2] + "/" + parts[3], strict=False)
            IPv4Address(parts[4])
            return len(parts) == 5 or parts[5].isdigit() and len(parts[5]) <= 3
        if len(parts) in (5, 6) and parts[:2] == ["ipv6", "route"] and _TOKEN.fullmatch(parts[2]):
            IPv6Network(parts[3], strict=False)
            IPv6Address(parts[4])
            return len(parts) == 5 or parts[5].isdigit() and len(parts[5]) <= 3
    except ValueError:
        return False
    return False


def select_network_lines(text: str) -> tuple[str, int, list[int]]:
    """Project only unambiguous interface/route syntax and return original line offsets."""
    lines = []
    offsets = []
    in_interface = False
    omitted = 0
    for number, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        indented = bool(raw[:1].isspace())
        if not indented:
            in_interface = bool(_INTERFACE.fullmatch(stripped))
            keep = in_interface or _valid_route(stripped)
        else:
            keep = in_interface and bool(_CHILD.fullmatch(stripped)
                                         or _valid_ipv4_address(stripped)
                                         or _valid_ipv6_address(stripped))
        if keep:
            lines.append(raw)
            offsets.append(number)
        elif stripped:
            omitted += 1
    return "\n".join(lines), omitted, offsets


def _reconcile_interfaces(config, interfaces):
    """Join only unique explicit physical/nameif matches in this revision."""
    unmatched = []
    for item in interfaces:
        names = {value.casefold() for value in (item.name, item.nameif) if value}
        matches = [native for native in config.device_interfaces if any(
            isinstance(value, str) and value.casefold() in names
            for value in (native.name, native.source_attributes.get("physical_interface"))
        )]
        if len(matches) != 1:
            unmatched.append(item)
            continue
        native = matches[0]
        if item.ip and item.mask:
            native.address = f"{item.ip}/{item.mask}"
            native.explicit_fields.append("address")
        native.source_attributes["lina_interface_evidence"] = {
            "name": item.name, "nameif": item.nameif, "vlan_id": item.vlan_id,
            "shutdown": item.shutdown, "source_line_number": item.source_attributes.get("source_line_number"),
            "verified": False,
        }
    return unmatched


def add_selected_lina(config, path: Path, member: str, *, byte_limit: int,
                      selection: str = "MANUAL_UNVERIFIED"):
    """Add only typed network evidence before derived views are built."""
    try:
        with path.open("rb") as handle:
            raw = handle.read(byte_limit + 1)
        if len(raw) > byte_limit or b"\x00" in raw:
            raise CollectionError("Selected LINA member exceeds limits or is binary.")
        text = raw.decode("utf-8")
    except (OSError, UnicodeError) as exc:
        raise CollectionError("Selected LINA member is not readable UTF-8 text.") from exc
    filtered, omitted, offsets = select_network_lines(text)
    # Never pass omitted source text to the parser. Remap retained line starts.
    parsed = CiscoFTDParser(filtered).parse_raw()
    safe_member = sanitize_raw_text(member)
    nat_count = add_lina_nat(config, text, safe_member)
    system_count = add_system_evidence(config, text, safe_member)
    add_lina_objects(config, text, safe_member)
    if not parsed.interfaces and not parsed.static_routes and not nat_count and not system_count:
        raise CollectionError("Selected member contains no supported LINA configuration statements.")
    for item in [*parsed.interfaces, *parsed.static_routes]:
        index = item.source_attributes.get("source_line_number")
        if isinstance(index, int) and 1 <= index <= len(offsets):
            item.source_attributes["source_line_number"] = offsets[index - 1]
        item.source_attributes["backup_member"] = safe_member
        item.source_attributes["backup_source_verified"] = False
        item.source_attributes["source_plane"] = "fmc-backup-lina"
        if isinstance(index, int) and 1 <= index <= len(offsets):
            retained_count = len(getattr(item, "raw_lines", ())) or 1
            item.source_attributes["source_line_end"] = offsets[min(index + retained_count - 2, len(offsets) - 1)]
    config.interfaces.extend(_reconcile_interfaces(config, parsed.interfaces))
    config.static_routes.extend(parsed.static_routes)
    config.source_metadata["lina_evidence"] = {
        "member": safe_member, "selection": selection, "omitted_nonempty_lines": omitted
    }
    for area, present in (("interfaces", parsed.interfaces), ("routing", parsed.static_routes)):
        if not present:
            continue
        config.source_metadata["coverage"][area] = {
            "status": "PARTIAL", "reason": "Selected archived LINA network statements; source completeness unverified"
        }
    config.unsupported_evidence.append({
        "source_path": "fmc-backup/lina", "reason":
        "Supported interface, static route, NAT, system and VPN source evidence extracted; complete VPN configuration, dynamic routing and compiled ACLs not mapped."
    })
