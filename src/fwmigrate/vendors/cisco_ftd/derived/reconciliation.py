"""Read-only reconciliation of native FMC and LINA backup objects, groups, and interfaces."""
from __future__ import annotations

from ipaddress import ip_address, ip_network
from typing import Any, Callable


def _norm_network_value(value: Any) -> str:
    if value is None:
        return ""
    if hasattr(value, "model_dump"):
        value = value.model_dump(mode="python", exclude_none=True)
    if isinstance(value, dict):
        if "cidr" in value:
            value = value["cidr"]
        elif "ip" in value:
            value = value["ip"]
        elif "start" in value and "end" in value:
            return f"{value['start']}-{value['end']}"
        elif "value" in value:
            value = value["value"]
        else:
            return str(sorted(value.items()))
    text = str(value).strip()
    if not text:
        return ""
    try:
        if "/" in text:
            net = ip_network(text, strict=False)
            return str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)
        return str(ip_address(text))
    except ValueError:
        return text.casefold()


def _norm_members(members: list[Any] | tuple[Any, ...]) -> frozenset[str]:
    out = set()
    for item in members:
        if isinstance(item, str) and item.strip():
            out.add(item.strip().casefold())
        elif isinstance(item, dict):
            val = item.get("name") or item.get("value") or item.get("source_id") or item.get("id")
            if val:
                out.add(str(val).strip().casefold())
    return frozenset(out)


def reconcile_named_records(
    rows: list[dict[str, Any]],
    *,
    is_fmc_backup: bool,
    key_fn: Callable[[dict[str, Any]], tuple[Any, ...] | None],
) -> list[dict[str, Any]]:
    """Consolidate matching fmc-backup and fmc-backup-lina rows while keeping provenance."""
    if not is_fmc_backup:
        return rows
    native_by_key: dict[tuple[Any, ...], dict[str, Any]] = {}
    result: list[dict[str, Any]] = []
    deferred_lina: list[dict[str, Any]] = []
    for row in rows:
        plane = row.get("source_plane")
        if plane == "fmc-backup":
            key = key_fn(row)
            if key is not None and key not in native_by_key:
                native_by_key[key] = row
            result.append(row)
        elif plane == "fmc-backup-lina":
            deferred_lina.append(row)
        else:
            result.append(row)

    for row in deferred_lina:
        key = key_fn(row)
        matched = native_by_key.get(key) if key is not None else None
        if matched is not None:
            matched["source_planes"] = ["fmc-backup", "fmc-backup-lina"]
            matched["reconciled"] = True
            if row.get("source_id") and matched.get("source_id") != row.get("source_id"):
                ids = list(matched.get("source_ids") or ([matched["source_id"]] if matched.get("source_id") else []))
                ids.append(row["source_id"])
                matched["source_ids"] = ids
            continue
        result.append(row)
    return result


def address_reconcile_key(row: dict[str, Any]) -> tuple[str, str] | None:
    name = row.get("name")
    if not isinstance(name, str) or not name.strip():
        return None
    return (name.strip().casefold(), _norm_network_value(row.get("value")))


def group_reconcile_key(row: dict[str, Any]) -> tuple[str, frozenset[str]] | None:
    name = row.get("name")
    if not isinstance(name, str) or not name.strip():
        return None
    return (name.strip().casefold(), _norm_members(row.get("members") or ()))


def service_reconcile_key(row: dict[str, Any]) -> tuple[str, str, str] | None:
    name = row.get("name")
    if not isinstance(name, str) or not name.strip():
        return None
    proto = str(row.get("protocol") or "").strip().casefold()
    port = str(row.get("port") or "").strip().casefold()
    return (name.strip().casefold(), proto, port)


def _format_ip(ip: str | None, mask: str | None) -> str | None:
    if not ip:
        return None
    if not mask:
        return ip
    try:
        net = ip_network(f"0.0.0.0/{mask}", strict=False)
        return f"{ip}/{net.prefixlen}"
    except ValueError:
        return f"{ip}/{mask}"


def _derive_interface_kind(item: Any) -> str:
    if getattr(item, "interface_type", None):
        return str(item.interface_type)
    name = getattr(item, "name", "") or ""
    if getattr(item, "etherchannel_id", None) is not None or name.casefold().startswith("port-channel"):
        return "port-channel"
    if "." in name or getattr(item, "vlan_id", None) is not None:
        return "subinterface"
    return "physical"


def _derive_parent(item: Any) -> str | None:
    if getattr(item, "parent_interface", None):
        return item.parent_interface
    name = getattr(item, "name", "") or ""
    if "." in name:
        return name.split(".", 1)[0]
    return None


def build_reconciled_interfaces(
    config: Any,
    *,
    scope_fn: Callable[[Any], Any],
    scope_details_fn: Callable[[Any], dict[str, Any]],
    ref_fn: Callable[[Any], Any],
    source_name_fn: Callable[[Any], str | None],
) -> list[dict[str, Any]]:
    """Reconcile LINA interfaces with scoped native device_interfaces and security zones."""
    zone_by_iface_id: dict[str, list[str]] = {}
    for zone in getattr(config, "security_zones", ()) or ():
        zname = zone.name or zone.source_id
        if not zname:
            continue
        for iface_ref in zone.interfaces or ():
            sid = getattr(iface_ref, "source_id", None)
            if sid and zname not in zone_by_iface_id.setdefault(sid, []):
                zone_by_iface_id[sid].append(zname)

    selected_device = (config.source_metadata.get("archived_device_evidence") or {}).get("device_uuid_candidate")
    scoped_native = [
        item for item in config.device_interfaces
        if not selected_device or not item.device_id or item.device_id == selected_device
    ]
    native_by_name: dict[str, Any] = {}
    native_by_phys_vlan: dict[tuple[str, int | None], Any] = {}
    for native in scoped_native:
        name = source_name_fn(native)
        if name:
            native_by_name.setdefault(name.casefold(), native)
        phys = (native.source_attributes or {}).get("physical_interface")
        vlan = (native.source_attributes or {}).get("vlan_tag")
        if isinstance(phys, str) and phys:
            native_by_phys_vlan.setdefault((phys.casefold(), vlan), native)

    matched_native_ids: set[str] = set()
    rows: list[dict[str, Any]] = []
    for item in config.interfaces:
        matched = None
        if config.source_plane == "fmc-backup":
            if item.nameif:
                matched = native_by_name.get(item.nameif.casefold())
            if matched is None and item.name:
                phys_key = (item.name.split(".", 1)[0].casefold(), item.vlan_id)
                matched = native_by_phys_vlan.get(phys_key) or native_by_name.get(item.name.casefold())
        ips = []
        if formatted := _format_ip(item.ip, item.mask):
            ips.append(formatted)
        if getattr(item, "standby_ip", None):
            ips.append(f"standby:{item.standby_ip}")
        ips.extend(getattr(item, "ipv6_addresses", ()) or ())
        zones = list(zone_by_iface_id.get(matched.source_id, [])) if matched and matched.source_id else []
        if matched and matched.source_id:
            matched_native_ids.add(matched.source_id)
        details = scope_details_fn(matched) if matched is not None else {}
        vlan_id = item.vlan_id
        if vlan_id is None and matched is not None:
            vlan_id = (matched.source_attributes or {}).get("vlan_tag")
        nameif = item.nameif or (source_name_fn(matched) if matched else None)
        mode = "management" if getattr(item, "management_only", False) else "routed" if (ips or nameif) else None
        row = {
            "name": item.name,
            "nameif": nameif,
            "display_name": nameif or item.name,
            "kind": _derive_interface_kind(item),
            "mode": mode,
            "vlan_id": vlan_id,
            "ip": ips,
            "zone": zones,
            "parent": _derive_parent(item),
            "aggregate": item.etherchannel_id,
            "mtu": getattr(item, "mtu", None),
            "security_level": getattr(item, "security_level", None),
            "physical_interfaces": [],
            "status": "SHUTDOWN" if item.shutdown else "PARTIAL" if config.source_plane == "fmc-backup" else "EXTRACTED",
            "scope": scope_fn(matched) if matched is not None else None,
            "scope_details": details,
            **details,
            "source_plane": (
                "fmc-backup"
                if matched is not None
                else (getattr(item, "source_attributes", {}) or {}).get("source_plane", config.source_plane)
            ),
        }
        if matched is not None:
            row["source_id"] = matched.source_id
            row["source_planes"] = ["fmc-backup", "fmc-backup-lina"]
            row["reconciled"] = True
        rows.append(row)

    for item in (*scoped_native, *config.source_interfaces):
        if item.source_id and item.source_id in matched_native_ids:
            continue
        details = scope_details_fn(item)
        zones = list(zone_by_iface_id.get(item.source_id, [])) if item.source_id else []
        if not zones and getattr(item, "zone", None):
            if z := ref_fn(item.zone):
                zones = [z]
        rows.append({
            "name": source_name_fn(item),
            "nameif": source_name_fn(item),
            "display_name": source_name_fn(item),
            "kind": item.interface_type,
            "vlan_id": (item.source_attributes or {}).get("vlan_tag"),
            "ip": [item.address] if item.address else [],
            "zone": zones,
            "source_id": item.source_id,
            "status": "EXTRACTED",
            "scope": scope_fn(item),
            "scope_details": details,
            **details,
            "source_plane": item.source_plane,
        })
    return rows
