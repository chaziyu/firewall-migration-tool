"""Report VMS objects and direct links without merging them into deployment rows."""

_COLLECTIONS = ("network_addresses", "network_groups", "protocol_port_objects",
                "port_object_groups", "security_zones", "other_objects")


def _links(item):
    return getattr(item, "members", None) or getattr(item, "interfaces", None) or ()


def snapshot_object_count(config):
    inventory = config.snapshot_inventory
    if inventory is None:
        return 0
    return sum(1 + len(_links(item)) for collection in _COLLECTIONS for item in getattr(inventory, collection))


def snapshot_group_bindings(details, graph):
    """Attach graph results to native selectors without changing source evidence."""
    if not graph or not graph.groups:
        return []
    rows = []
    for field, binding in details.get("native_bindings", {}).items():
        if not isinstance(binding, dict):
            continue
        entries = binding.get("entries", ()) if "entries" in binding else (binding,)
        for position, entry in enumerate(entries, 1):
            if not isinstance(entry, dict):
                continue
            uid = entry.get("inventory_id")
            if uid in graph.groups:
                rows.append({"selector": field, "position": position, "inventory_id": uid,
                             **graph.groups[uid]})
    return rows


def snapshot_object_rows(config, graph=None):
    inventory = config.snapshot_inventory
    if inventory is None:
        return
    for collection in _COLLECTIONS:
        for item in getattr(inventory, collection):
            attrs = item.source_attributes
            members = _links(item)
            literals = getattr(item, "literal_members", None) or ()
            value = getattr(item, "value", None)
            definition_type = getattr(item, "address_type", None)
            if attrs.get("native_group") is True:
                definition_type = "Group"
            elif collection == "network_groups":
                definition_type = "Compound"
            elif collection == "protocol_port_objects":
                definition_type = "Service"
            if collection == "protocol_port_objects":
                value = {"protocol": item.protocol, "port": item.port,
                         "icmp_type": item.icmp_type, "icmp_code": item.icmp_code,
                         "source_port": item.raw_extra.get("source_port")}
            elif literals:
                value = [{"type": ref.source_type, "value": ref.value} for ref in literals]
            elif collection == "other_objects":
                value = item.raw_extra.get("urls") or item.raw_extra.get("port_ranges") or item.raw_extra
            yield {"record_kind": "Object", "name": item.name, "type": attrs.get("native_type"),
                   "definition_type": definition_type, "source_id": item.source_id,
                   "value": value, "member_count": len(members),
                   "group_status": graph.groups.get(item.source_id, {}).get("status") if graph else None,
                   "status": "ARCHIVED UNVERIFIED", "source_plane": item.source_plane,
                   "scope": item.source_context, "details": item.raw_extra}
            for position, ref in enumerate(members, 1):
                status = ref.source_attributes.get("status", "UNVERIFIED")
                if graph and (item.source_id, ref.source_id) in graph.cycle_edges:
                    status = "CYCLE"
                yield {"record_kind": "Link", "type": attrs.get("native_type"),
                       "parent_id": item.source_id, "target_id": ref.source_id,
                       "value": ref.name or ref.value, "position": position,
                       "status": status,
                       "group_status": graph.groups.get(ref.source_id, {}).get("status") if graph else None,
                       "source_plane": item.source_plane, "scope": item.source_context,
                       "details": ref.source_attributes}
