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
    # Dotted decimal is already canonical or rejected unchanged by ip_address.
    # This comparison key never validates or promotes a source value.
    if text.isascii() and text.replace(".", "").isdigit():
        return text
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


def lina_description_evidence(item):
    if item.source_plane != "fmc-backup-lina":
        return None
    evidence = item.source_attributes.get("lina_description_evidence")
    if not evidence:
        return None
    return {**evidence, "description": item.description, "source_id": item.source_id,
            "source_plane": item.source_plane}


def reconciliation_scope(item):
    """Return an internal namespace for cross-plane semantic reconciliation."""
    scope = item.source_scope
    context = scope.source_context
    if context is None and (scope.archive_id or scope.revision):
        context = f"archive:{scope.archive_id}/revision:{scope.revision}"
    return (context, scope.domain_id, scope.device_id, scope.ownership)


def _scopes_compatible(left, right) -> bool:
    if left is None or right is None:
        return left is right
    left_context, left_domain, left_device, left_owner = left
    right_context, right_domain, right_device, right_owner = right
    if left_context != right_context or left_domain != right_domain:
        return False
    if left_device and right_device:
        return left_device == right_device
    if left_device:
        return right_owner in {"domain", "global"}
    if right_device:
        return left_owner in {"domain", "global"}
    return True


def reconcile_named_records(
    rows: list[dict[str, Any]],
    *,
    is_fmc_backup: bool,
    key_fn: Callable[[dict[str, Any]], tuple[Any, ...] | None],
) -> list[dict[str, Any]]:
    """Consolidate matching fmc-backup and fmc-backup-lina rows while keeping provenance."""
    if not is_fmc_backup:
        return rows
    native_by_key: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
    result: list[dict[str, Any]] = []
    deferred_lina: list[dict[str, Any]] = []
    for row in rows:
        plane = row.get("source_plane")
        if plane == "fmc-backup":
            key = key_fn(row)
            if key is not None:
                native_by_key.setdefault(key, []).append(row)
            result.append(row)
        elif plane == "fmc-backup-lina":
            if row.get("_item") is not None and (evidence := lina_description_evidence(row["_item"])):
                row["lina_description_evidence"] = [evidence]
            deferred_lina.append(row)
        else:
            result.append(row)

    for row in deferred_lina:
        key = key_fn(row)
        candidates = native_by_key.get(key, ()) if key is not None else ()
        if "_reconcile_scope" in row:
            candidates = [candidate for candidate in candidates if _scopes_compatible(
                candidate.get("_reconcile_scope"), row.get("_reconcile_scope"))]
        matched = candidates[0] if len(candidates) == 1 else None
        if matched is not None:
            matched["source_planes"] = ["fmc-backup", "fmc-backup-lina"]
            matched["reconciled"] = True
            if row.get("referenced_by"):
                matched.setdefault("referenced_by", []).extend(row["referenced_by"])
            if row.get("lina_description_evidence"):
                matched.setdefault("lina_description_evidence", []).extend(row["lina_description_evidence"])
            if row.get("source_id") and matched.get("source_id") != row.get("source_id"):
                ids = list(matched.get("source_ids") or ([matched["source_id"]] if matched.get("source_id") else []))
                ids.append(row["source_id"])
                matched["source_ids"] = ids
            continue
        result.append(row)
    for row in result:
        row.pop("_members", None)
        row.pop("_reconcile_scope", None)
    return result


def address_reconcile_key(row: dict[str, Any]) -> tuple[str, str] | None:
    name = row.get("name")
    if not isinstance(name, str) or not name.strip():
        return None
    if row.get("fqdn_reference_unverified") and row.get("type") != "FQDN":
        return None
    if row.get("type") == "FQDN":
        # Numeric operands are still FQDN evidence, never interchangeable with a Host.
        return (name.strip().casefold(), "fqdn:" + str(row.get("value")).casefold())
    value = _norm_network_value(row.get("value"))
    return (name.strip().casefold(), value)


def group_evidence(item):
    # Display names may collide or be resolved differently in deferred views.
    if item.raw_extra.get("inline_service_members") or item.source_attributes.get("definition_complete") is False:
        return None
    return tuple((ref.name or ref.source_id, str(ref.value)) for ref in (
        *(item.members or ()), *(getattr(item, "literal_members", None) or ())))


def group_reconcile_key(row: dict[str, Any]) -> tuple[Any, ...] | None:
    name = row.get("name")
    if not isinstance(name, str) or not name.strip():
        return None
    if "_members" in row:
        return (name.strip().casefold(), row["_members"]) if row["_members"] else None
    return (name.strip().casefold(), _norm_members(row.get("members") or ()))


def service_reconcile_key(row: dict[str, Any]) -> tuple[Any, ...] | None:
    name = row.get("name")
    if not isinstance(name, str) or not name.strip():
        return None
    if row.get("source_port") is not None:
        return None
    proto = str(row.get("protocol") or "").strip().casefold()
    port = str(row.get("port") or "").strip().casefold()
    return (name.strip().casefold(), proto, port, *(
        str(row[key]).casefold() if row.get(key) is not None else None
        for key in ("end_port", "icmp_type", "icmp_code")
    ))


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

    evidence = config.archived_device_evidence
    selected_device = evidence.device_uuid_candidate if evidence else None
    scoped_native = [
        item for item in config.device_interfaces
        if not selected_device or not item.device_id or item.device_id == selected_device
    ]
    verified = {row["source_line_number"]: row["native_source_id"]
                for row in config.source_metadata.get("lina_interface_reconciliation", ())
                if row.get("scope_verified") and not row.get("address_conflict")
                and row.get("source_line_number") and row.get("native_source_id")}
    by_id = {}
    for native in scoped_native:
        by_id[native.source_id] = native if native.source_id not in by_id else None
    scoped_keys = {}
    for native in scoped_native:
        physical = native.source_attributes.get("physical_interface")
        if (selected_device and native.device_id == selected_device and native.source_id
                and native.name and isinstance(physical, str) and physical):
            key = (native.name.casefold(), physical.casefold(), native.source_attributes.get("vlan_tag"))
            scoped_keys[key] = native if key not in scoped_keys else None
    access = {}
    mtus = {}
    for setting in config.management_settings:
        values = setting.values
        if not values or setting.source_attributes.get("source_plane") != "fmc-backup-lina":
            continue
        if setting.setting == "mtu":
            mtus.setdefault(values[0], set()).add(int(values[1]))
        elif setting.setting in {"ssh access", "http access", "icmp access", "snmp host"}:
            interface = values[0] if setting.setting == "snmp host" else values[-1]
            access.setdefault(interface, []).append({"setting": setting.setting, "values": values})

    matched_native_ids: set[str] = set()
    rows: list[dict[str, Any]] = []
    for item in config.interfaces:
        matched = None
        if config.source_plane == "fmc-backup" and selected_device:
            candidate = by_id.get(verified.get(item.source_attributes.get("source_line_number")))
            if candidate is None and item.nameif and item.name and item.vlan_id is not None:
                key = (item.nameif.casefold(), item.name.split(".", 1)[0].casefold(), item.vlan_id)
                possible = scoped_keys.get(key)
                if (possible and item.source_attributes.get("device_id", selected_device) == selected_device
                        and not possible.address and item.source_attributes.get("source_plane") == "fmc-backup-lina"):
                    candidate = possible
            if candidate and candidate.device_id == selected_device and candidate.source_id not in matched_native_ids:
                matched = candidate
        ips = []
        if formatted := _format_ip(item.ip, item.mask):
            ips.append(formatted)
        elif matched is not None and matched.address and verified.get(item.source_attributes.get("source_line_number")) == matched.source_id:
            ips.append(matched.address)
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
        if config.source_plane == "fmc-backup":
            row["backup_member"] = item.source_attributes.get("backup_member")
            row["management"] = access.get(nameif, "Unknown")
            if row["mtu"] is None and len(mtus.get(nameif, ())) == 1:
                row["mtu"] = next(iter(mtus[nameif]))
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
        attributes = item.source_attributes or {}
        physical = attributes.get("physical_interface")
        native_kind = str(item.interface_type or "").casefold().replace("-", "").replace("_", "").replace(" ", "")
        parent = None
        if "subinterface" in native_kind:
            if isinstance(physical, str) and physical:
                base, dot, suffix = physical.rpartition(".")
                parent = base if dot and suffix.isdigit() else physical
            elif isinstance(item.name, str):
                base, dot, suffix = item.name.rpartition(".")
                if dot and suffix.isdigit():
                    parent = base
        rows.append({
            "name": source_name_fn(item),
            "nameif": source_name_fn(item),
            "display_name": source_name_fn(item),
            "kind": item.interface_type,
            "parent": parent,
            "physical_interface": physical,
            **({"management": "Unknown", "mtu": item.source_attributes.get("mtu")}
               if config.source_plane == "fmc-backup" else {}),
            "vlan_id": (item.source_attributes or {}).get("vlan_tag"),
            "ip": [item.address] if item.address else [],
            "zone": zones,
            "source_id": item.source_id,
            "status": "SHUTDOWN" if getattr(item, "shutdown", False) else "EXTRACTED",
            "scope": scope_fn(item),
            "scope_details": details,
            **details,
            "source_plane": item.source_plane,
        })
    return rows



def build_ftd_topology_rows(interfaces: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Project scoped interface relationships without creating inventory records.

    A selected archived CLI member is its own evidence namespace. Native
    interface records may be linked only within an explicit device scope.
    Missing parent references are display-only; ambiguous matches stay flat.
    """
    from collections import Counter, defaultdict

    rows = [
        {**row, "topology_id": f"ftd-interface:{index}", "topology_parent_id": None}
        for index, row in enumerate(interfaces)
    ]

    def scope_key(row, index):
        member = row.get("backup_member")
        if member:
            return ("archived-member", member)
        if row.get("source_plane") == "ftd-cli":
            return ("ftd-cli",)
        if row.get("device_id"):
            return ("device", row.get("domain_id"), row.get("source_context"), row["device_id"])
        # Unknown ownership must not collapse identical names across devices.
        return ("unscoped", index)

    def names(row):
        name = row.get("name")
        physical = row.get("physical_interface")
        # For native subinterfaces, physicalInterface can be the parent name;
        # it is not an alternate identity of the child.
        return {
            value.casefold()
            for value in (name, physical if not row.get("parent") else None)
            if isinstance(value, str) and value
        }

    by_name = defaultdict(list)
    scopes = [scope_key(row, index) for index, row in enumerate(rows)]
    for index, row in enumerate(rows):
        for name in names(row):
            by_name[(scopes[index], name)].append(row)

    placeholders = {}
    for index, row in enumerate(list(rows)):
        parent = row.get("parent")
        if not isinstance(parent, str) or not parent:
            continue
        key = (scopes[index], parent.casefold())
        candidates = by_name.get(key, [])
        if len(candidates) == 1 and candidates[0] is not row:
            row["topology_parent_id"] = candidates[0]["topology_id"]
        elif candidates:
            row["topology_issues"] = ["Parent reference is ambiguous or self-referential"]
        else:
            if key not in placeholders:
                reference = {
                    "name": parent,
                    "kind": "Parent reference",
                    "status": "Referenced only",
                    "object_family": "interface-reference",
                    "topology_id": f"ftd-parent-reference:{len(placeholders)}",
                    "topology_parent_id": None,
                }
                # Never copy an IP, zone, interface state or native source ID
                # from a child into a parent that was not extracted.
                if row.get("backup_member"):
                    reference["backup_member"] = row["backup_member"]
                elif row.get("device_id"):
                    for field in ("scope", "source_context", "domain_id", "device_id", "device_name"):
                        if row.get(field) is not None:
                            reference[field] = row[field]
                placeholders[key] = reference
                rows.append(reference)
            row["topology_parent_id"] = placeholders[key]["topology_id"]

    by_id = {row["topology_id"]: row for row in rows}
    for row in rows:
        seen = {row["topology_id"]}
        parent_id = row["topology_parent_id"]
        while parent_id:
            if parent_id in seen:
                row["topology_parent_id"] = None
                row["topology_issues"] = ["Cyclic parent reference"]
                break
            seen.add(parent_id)
            parent_id = by_id[parent_id]["topology_parent_id"]

    counts = Counter(row["topology_parent_id"] for row in rows)
    for row in rows:
        row["topology_child_count"] = counts[row["topology_id"]]
        depth = 0
        parent_id = row["topology_parent_id"]
        while parent_id:
            depth += 1
            parent_id = by_id[parent_id]["topology_parent_id"]
        row["topology_depth"] = depth
    return rows


def archived_vpn_rows(config):
    """Join explicit selected-member keys only. Shared interface is not proof of traffic flow."""
    evidence = config.source_metadata.get("lina_vpn_evidence", ())
    if not evidence:
        return ()
    from collections import defaultdict

    routes, nat, acl_lines, proposals = (defaultdict(list) for _ in range(4))
    for proposal in config.ipsec_proposals:
        if proposal.source_plane == "fmc-backup-lina" and proposal.name:
            proposals[proposal.source_context, proposal.name].append(proposal.source_id)
    for route in config.static_routes:
        if route.source_attributes.get("source_plane") == "fmc-backup-lina":
            routes[route.interface].append(route.source_attributes.get("source_line_number"))
    for policy in config.nat_policies:
        if policy.source_plane != "fmc-backup-lina":
            continue
        for rules in (policy.manual_rules_before_auto, policy.auto_rules, policy.manual_rules_after_auto):
            for rule in rules or ():
                for interface in (rule.source_interface, rule.destination_interface):
                    if interface and interface.name:
                        nat[interface.name].append(rule.observed_collection_order)
    for entry in evidence:
        if entry.get("kind") == "vpn-acl":
            acl_lines[entry["name"]].append(entry["source_line_number"])
    result = []
    for entry in evidence:
        row = dict(entry)
        if row.get("kind") == "crypto-map-binding":
            interface = row["interface"]
            row["same_interface_route_lines"] = routes.get(interface, [])
            row["same_interface_nat_lines"] = nat.get(interface, [])
        if row.get("field") in {"match address", "split-tunnel-network-list value", "vpn-filter value"}:
            row["acl_lines"] = acl_lines.get(row["value"], [])
            row["acl_evidence"] = "Partial" if row["acl_lines"] else "Unverified"
        if row.get("field") == "set ikev2 ipsec-proposal":
            references = []
            for name in row.get("values") or [row.get("value")]:
                matches = proposals.get((row.get("backup_member"), name), ())
                references.append({"name": name, "candidate_ids": list(matches[:32]),
                                   "candidate_count": len(matches),
                                   "status": "AMBIGUOUS" if len(matches) > 1 else
                                   "UNVERIFIED_CANDIDATE" if matches else "UNRESOLVED"})
            row["proposal_references"] = references
        result.append(row)
    return tuple(result)


def reconcile_fqdn_evidence(config, candidates=None):
    """Compare explicit IDs only within the selected revision, independently of display merging."""
    native, cli = {}, {}
    context = f"archive:{config.source_metadata.get('archive_id')}/revision:{config.source_metadata.get('revision')}"
    for item in config.network_addresses:
        marker = item.source_attributes.get("fqdn_id")
        if marker is None:
            marker = item.source_attributes.get("numeric_fqdn_marker")
        if marker is None or item.source_context != context:
            continue
        key = str(marker)
        if not key.isascii() or not key.isdecimal() or len(key) > 20:
            continue
        if item.source_plane == "fmc-backup":
            index = native
        elif item.source_plane == "fmc-backup-lina":
            index = cli
        else:
            continue
        index[key] = None if key in index or item.source_attributes.get("duplicate_source_lines") else item

    manual = config.source_metadata.get("lina_evidence", {}).get("selection") == "MANUAL_UNVERIFIED"
    evidence = {}
    for key in native.keys() | cli.keys():
        left, right = native.get(key), cli.get(key)
        if (key in native and left is None) or (key in cli and right is None):
            status = "AMBIGUOUS"
        elif left is None or right is None:
            status = "CLI_ONLY" if left is None else "NATIVE_ONLY"
        elif (left.domain_id and right.domain_id and left.domain_id != right.domain_id
              or left.name and right.name and left.name.casefold() != right.name.casefold()):
            status = "NAME_OR_SCOPE_CONFLICT"
        elif (left.address_type == "Host" and right.address_type == "FQDN"
              and right.source_attributes.get("fqdn_reference_unverified")):
            try:
                same_ip = ip_address(left.value) == ip_address(right.value)
            except (ValueError, TypeError):
                same_ip = False
            status = ("MANUAL_NUMERIC_CANDIDATE" if manual else "ID_NUMERIC_LITERAL_MATCH") if same_ip else "CONFLICT"
        elif left.address_type != "FQDN" or right.address_type != "FQDN" or right.source_attributes.get("fqdn_reference_unverified"):
            status = "UNVERIFIED_OPERAND"
        elif (left.address_family and right.address_family and left.address_family != right.address_family
              or not left.value or not right.value or left.value.casefold() != right.value.casefold()):
            status = "CONFLICT"
        else:
            status = "MANUAL_CANDIDATE" if manual else "ID_LITERAL_MATCH"
        evidence[(context, key)] = status
        if candidates is not None and right is not None and status in {
            "ID_LITERAL_MATCH", "MANUAL_CANDIDATE", "ID_NUMERIC_LITERAL_MATCH", "MANUAL_NUMERIC_CANDIDATE"
        }:
            candidates[(context, key)] = {
                "address_family": right.address_family,
                "line": right.source_attributes.get("fqdn_line_number"),
                "member": right.source_attributes.get("backup_member"),
                "status": status,
            }
    return evidence


def fqdn_evidence(item, evidence):
    marker = item.source_attributes.get("fqdn_id")
    if marker is None:
        marker = item.source_attributes.get("numeric_fqdn_marker")
    if marker is not None:
        return evidence.get((item.source_context, str(marker)))
    return None


def fqdn_cli_candidate(item, candidates):
    marker = item.source_attributes.get("fqdn_id")
    if marker is None:
        marker = item.source_attributes.get("numeric_fqdn_marker")
    if marker is None:
        return None
    candidate = candidates.get((item.source_context, str(marker)))
    if not candidate:
        return None
    parts = [candidate.get("address_family") or "Family unspecified"]
    if candidate.get("line") is not None:
        parts.append(f"line {candidate['line']}")
    if candidate.get("member"):
        parts.append(candidate["member"])
    return " · ".join(parts)


def reconcile_acl_evidence(config):
    """An observed numeric ID is a candidate, never an effective policy decision."""
    from collections import defaultdict

    owners = defaultdict(list)
    context = f"archive:{config.source_metadata.get('archive_id')}/revision:{config.source_metadata.get('revision')}"

    def record(item, kind, identifier):
        if item.source_context == context and item.source_plane == "fmc-backup" and type(identifier) is int:
            owners[identifier].append(kind)

    for policy in config.access_control_policies:
        record(policy, "acp_default", policy.source_attributes.get("default_settings", {}).get("native_rule_id"))
        for rule in policy.rules or ():
            record(rule, "acp", rule.source_attributes.get("native_rule_id"))
    for policy in config.prefilter_policies:
        record(policy, "prefilter_default", policy.source_attributes.get("default_rule_id"))
    for rule in config.prefilter_rules:
        record(rule, "prefilter", rule.source_attributes.get("native_rule_id"))

    metadata = config.source_metadata
    lines = defaultdict(list)
    for row in metadata.get("lina_acl_rows", ()):
        lines[row["rule_id"]].append(row)
    bindings = defaultdict(list)
    for binding in reconcile_acl_bindings(config):
        bindings[binding["acl_ordinal"]].append(binding)
    result = {}
    for identifier in owners.keys() | lines.keys():
        candidates = owners.get(identifier, ())
        rows = lines.get(identifier, ())
        actions = sorted({r["action"] for r in rows if r["action"]})
        if len(candidates) > 1:
            status = "AMBIGUOUS"
        elif not candidates:
            status = "CLI_ONLY"
        elif not rows:
            status = "NO_OBSERVED_MATCH" if "lina_acl_rows" in metadata else "CLI_UNAVAILABLE"
        elif not actions:
            status = "REMARK_ONLY"
        elif len(actions) > 1:
            status = "MIXED_ACTIONS"
        else:
            status = "ID_CANDIDATE"
        result[identifier] = {
            "status": status, "owner_kind": candidates[0] if len(candidates) == 1 else None,
            "actions": actions, "lines": [row["line"] for row in rows],
            "selection": metadata.get("lina_evidence", {}).get("selection"),
            "truncated": bool(metadata.get("lina_acl_counts", {}).get("truncated")),
        }
        linked = [binding for ordinal in dict.fromkeys(row.get("acl_ordinal") for row in rows)
                  for binding in bindings.get(ordinal, ())]
        if linked:
            result[identifier]["acl_bindings"] = linked
    from .acl_selectors import attach_acl_selector_evidence

    attach_acl_selector_evidence(config, result)
    return result


def reconcile_acl_bindings(config):
    metadata = config.source_metadata
    declared = {row.get("acl_ordinal") for key in ("lina_acl_rows", "lina_acl_unidentified")
                for row in metadata.get(key, ())}
    return tuple({**row, "status": "ACL_OBSERVED" if row["acl_ordinal"] in declared else "ACL_NOT_OBSERVED"}
                 for row in metadata.get("lina_acl_bindings", ()))


def reconcile_policy_maps(config):
    """Link only unique, explicit names in the selected member."""
    from collections import defaultdict

    metadata = config.source_metadata
    rows = metadata.get("lina_policy_map_rows", ())
    definitions = defaultdict(list)
    for row in rows:
        if row["kind"] in {"policy-map", "class-map", "tcp-map"}:
            definitions[(row["kind"], row["name"])].append(row)
    declared_acls = {row.get("acl_ordinal") for key in ("lina_acl_rows", "lina_acl_unidentified")
                     for row in metadata.get(key, ())}
    result = {}
    for row in rows:
        target = None
        if row["kind"] == "policy-class":
            target = ("class-map", row["target_name"])
        elif row["kind"] == "service-policy":
            target = ("policy-map", row["target_name"])
        elif row["kind"] == "connection-options":
            target = ("tcp-map", row["target_name"])
        elif row["kind"] == "inspect" and row.get("target_name"):
            target = ("policy-map", row["target_name"])
        evidence = dict(row)
        if target:
            candidates = definitions.get(target, ())
            if row["kind"] == "inspect":
                candidates = [item for item in candidates if item.get("protocol") == row.get("protocol")]
            elif row["kind"] == "service-policy":
                candidates = [item for item in candidates if not item.get("protocol")]
            evidence["target_status"] = "AMBIGUOUS" if len(candidates) > 1 else (
                "OBSERVED" if candidates else "NOT_OBSERVED")
            if len(candidates) == 1:
                evidence["target_line"] = candidates[0]["line"]
        elif row.get("match") == "access-list":
            evidence["target_status"] = "OBSERVED" if row["acl_ordinal"] in declared_acls else "NOT_OBSERVED"
        result[row["line"]] = evidence
    return result
