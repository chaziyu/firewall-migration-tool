"""Limited, explicitly selected archived LINA evidence.

The original running-config member has not been established across FMC versions.
This adapter never assumes an arbitrary CLI-like member is authoritative.
"""
from __future__ import annotations

import re
from collections import Counter
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from pathlib import Path

from fwmigrate.collection.contracts import CollectionError
from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from ...cli.parser import CiscoFTDParser
from .lina_acl import collect_acl_binding, collect_acl_evidence
from .lina_crypto import add_lina_crypto
from .lina_identity import add_lina_identity
from .lina_nat import add_lina_nat
from .lina_objects import add_lina_objects
from .lina_pools import add_lina_pools
from .lina_system import add_system_evidence
from .provenance import lina_source_provenance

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
        if 5 <= len(parts) <= 8 and parts[0] == "route" and _TOKEN.fullmatch(parts[1]):
            IPv4Network(parts[2] + "/" + parts[3], strict=False)
            IPv4Address(parts[4])
            return (len(parts) == 5 or bool(re.fullmatch(
                r"(?:[0-9]{1,3}(?: track [0-9]{1,5})?|tunneled)", " ".join(parts[5:]))))
        if len(parts) in (5, 6) and parts[:2] == ["ipv6", "route"] and _TOKEN.fullmatch(parts[2]):
            IPv6Network(parts[3], strict=False)
            IPv6Address(parts[4])
            return len(parts) == 5 or parts[5].isdigit() and len(parts[5]) <= 3
    except ValueError:
        return False
    return False


def select_network_lines(text: str, *, acl=None, identities=None) -> tuple[str, int, list[int]]:
    """Project only unambiguous interface/route syntax and return original line offsets."""
    lines = []
    offsets = []
    in_interface = False
    omitted = 0
    if identities is None:
        identities = {}
    for number, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        indented = bool(raw[:1].isspace())
        if not indented:
            if acl is not None and stripped[:12].lower() == "access-list ":
                collect_acl_evidence(acl, stripped, number, identities)
            elif acl is not None and stripped[:13].lower() == "access-group ":
                collect_acl_binding(acl, stripped, number, identities)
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


def _reconcile_interfaces(config, interfaces, *, device_id=None):
    """Keep archived interface evidence separate until device scope is explicit."""
    unmatched = []
    evidence = config.source_metadata.setdefault("lina_interface_reconciliation", [])
    occurrences = Counter((item.name.casefold(), (item.nameif or "").casefold()) for item in interfaces)
    candidates = [
        native for native in config.device_interfaces
        if not device_id or not native.device_id or native.device_id == device_id
    ]
    for item in interfaces:
        names = {value.casefold() for value in (item.name, item.nameif) if value}
        matches = [native for native in candidates
                   if any(isinstance(value, str) and value.casefold() in names
                          for value in (native.name, native.source_attributes.get("physical_interface")))]
        if len(matches) != 1:
            if matches:
                evidence.append({
                    "name": item.name, "nameif": item.nameif,
                    "source_line_number": item.source_attributes.get("source_line_number"),
                    "backup_member": item.source_attributes.get("backup_member"),
                    "native_candidate_ids": [native.source_id for native in matches[:256]],
                    "native_candidate_count": len(matches), "scope_verified": False,
                    "address_conflict": False, "deduplicated": False,
                    "backup_source_verified": False,
                })
            unmatched.append(item)
            continue
        native = matches[0]
        address = f"{item.ip}/{item.mask}" if item.ip and item.mask else None
        physical = native.source_attributes.get("physical_interface")
        scoped = bool(device_id and native.device_id == device_id
                      and item.source_attributes.get("device_id") == device_id
                      and occurrences[(item.name.casefold(), (item.nameif or "").casefold())] == 1
                      and physical and physical.casefold() == item.name.casefold()
                      and native.name and item.nameif and native.name.casefold() == item.nameif.casefold())
        conflict = bool(native.address and address and native.address != address)
        # A separate LINA record retains fields absent from the native object.
        additional = bool((address and not native.address) or item.ipv6_addresses
                          or (item.vlan_id is not None and
                              item.vlan_id != native.source_attributes.get("vlan_tag"))
                          or (item.ip and not item.mask)
                          or any(value is not None for value in (
                              item.interface_type, item.parent_interface, item.etherchannel_id,
                              item.etherchannel_mode, item.bridge_group, item.management_only,
                              item.security_level, item.standby_ip, item.description, item.mtu, item.shutdown)))
        deduplicated = scoped and not conflict and not additional
        evidence.append({
            "native_source_id": native.source_id, "native_source_context": native.source_context,
            "name": item.name, "nameif": item.nameif, "vlan_id": item.vlan_id,
            "address": address, "shutdown": item.shutdown,
            "source_line_number": item.source_attributes.get("source_line_number"),
            "backup_member": item.source_attributes.get("backup_member"),
            "scope_verified": scoped, "address_conflict": conflict, "deduplicated": deduplicated,
            "backup_source_verified": False,
        })
        if not deduplicated:
            unmatched.append(item)
    return unmatched


def add_selected_lina(config, path: Path, member: str, *, byte_limit: int,
                      selection: str = "MANUAL_UNVERIFIED", device_id: str | None = None):
    """Add only typed network evidence before derived views are built."""
    try:
        with path.open("rb") as handle:
            raw = handle.read(byte_limit + 1)
        if len(raw) > byte_limit or b"\x00" in raw:
            raise CollectionError("Selected LINA member exceeds limits or is binary.")
        text = raw.decode("utf-8")
    except (OSError, UnicodeError) as exc:
        raise CollectionError("Selected LINA member is not readable UTF-8 text.") from exc
    acl = {"candidates": 0, "unsupported": 0, "excluded": 0, "truncated": 0, "rows": []}
    identities = {}
    filtered, omitted, offsets = select_network_lines(text, acl=acl, identities=identities)
    # Never pass omitted source text to the parser. Remap retained line starts.
    parsed = CiscoFTDParser(filtered).parse_raw()
    safe_member = sanitize_raw_text(member)
    object_count = add_lina_objects(config, text, safe_member)
    pool_counts = add_lina_pools(config, text, safe_member)
    config.source_metadata["lina_pool_counts"] = pool_counts
    nat_count = add_lina_nat(config, text, safe_member)
    system_count = add_system_evidence(config, text, safe_member, acl_identities=identities,
                                       acl_bindings=acl.get("bindings", ()))
    crypto_count = add_lina_crypto(config, text, safe_member)
    add_lina_identity(config, text, safe_member)
    if (not parsed.interfaces and not parsed.static_routes and not nat_count and not system_count
            and not crypto_count and not object_count and not pool_counts.get("projected") and not acl["rows"]):
        raise CollectionError("Selected member contains no supported LINA configuration statements.")
    for item in [*parsed.interfaces, *parsed.static_routes]:
        index = item.source_attributes.get("source_line_number")
        line_start = index
        if isinstance(index, int) and 1 <= index <= len(offsets):
            line_start = offsets[index - 1]
            item.source_attributes["source_line_number"] = line_start
        item.source_attributes["backup_member"] = safe_member
        item.source_attributes["backup_source_verified"] = False
        item.source_attributes["source_plane"] = "fmc-backup-lina"
        line_end = line_start
        if isinstance(index, int) and 1 <= index <= len(offsets):
            retained_count = len(getattr(item, "raw_lines", ())) or 1
            line_end = offsets[min(index + retained_count - 2, len(offsets) - 1)]
            item.source_attributes["source_line_end"] = line_end
        category = "interfaces" if item in parsed.interfaces else "routes"
        item.source_attributes.update(lina_source_provenance(
            config,
            member=safe_member,
            source_path=f"lina/{category}",
            resource_kind="interface" if category == "interfaces" else "static-route",
            line_start=line_start,
            line_end=line_end,
        ))
    for route in parsed.static_routes:
        parts = route.raw_line.split()
        if len(parts) == 8 and parts[6] == "track":
            route.source_attributes["track_id"] = int(parts[7])
        if parts[-1] == "tunneled":
            route.source_attributes["tunneled"] = True
    config.interfaces.extend(_reconcile_interfaces(config, parsed.interfaces, device_id=device_id))
    config.static_routes.extend(parsed.static_routes)
    config.source_metadata["lina_acl_rows"] = acl.pop("rows")
    config.source_metadata["lina_acl_bindings"] = acl.pop("bindings", [])
    config.source_metadata["lina_acl_unidentified"] = acl.pop("unidentified", [])
    config.source_metadata["lina_acl_counts"] = acl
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
        "Supported interface, static route, NAT, system and VPN source evidence extracted; VPN, routing and compiled ACL coverage remains incomplete."
    })
