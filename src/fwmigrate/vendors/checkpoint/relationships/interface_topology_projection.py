"""Scoped Check Point interface topology projection shared by reports."""


def build_checkpoint_topology_rows(interfaces):
    # Only link unambiguous, explicitly declared parent interfaces on the same device.
    # Preserve all flat inventory rows, including conflicting source records.
    topology_rows = []
    topology_keys = {}
    for index, row in enumerate(interfaces):
        owner = (
            row.get("scope"),
            row.get("device_uid") or row.get("gateway_uid") or row.get("device"),
            row.get("cluster_member"),
        )
        key = (*owner, row.get("name"))
        topology_keys.setdefault(key, []).append(index)
        topology_rows.append(
            {
                **row,
                "topology_id": f"checkpoint-interface:{index}",
                "topology_parent_id": None,
            }
        )
    for index, row in enumerate(topology_rows):
        owner = (
            row.get("scope"),
            row.get("device_uid") or row.get("gateway_uid") or row.get("device"),
            row.get("cluster_member"),
        )
        if not owner[1] or not row.get("parent"):
            continue
        candidates = topology_keys.get((*owner, row["parent"]), [])
        if len(candidates) == 1 and candidates[0] != index:
            row["topology_parent_id"] = topology_rows[candidates[0]]["topology_id"]
    # Bond membership is a separate explicit relationship. Only assign a parent
    # when the member has exactly one candidate bond and no existing parent.
    bond_parents = {}
    for index, row in enumerate(topology_rows):
        owner = (
            row.get("scope"),
            row.get("device_uid") or row.get("gateway_uid") or row.get("device"),
            row.get("cluster_member"),
        )
        if not owner[1]:
            continue
        for member in row.get("aggregate_members") or ():
            candidates = topology_keys.get((*owner, member), [])
            if len(candidates) == 1 and candidates[0] != index:
                bond_parents.setdefault(candidates[0], set()).add(row["topology_id"])
    for index, parents in bond_parents.items():
        row = topology_rows[index]
        if (
            len(parents) == 1
            and not row["topology_parent_id"]
            and not row.get("parent")
        ):
            row["topology_parent_id"] = next(iter(parents))
    by_id = {row["topology_id"]: row for row in topology_rows}
    for row in topology_rows:
        seen = {row["topology_id"]}
        parent_id = row["topology_parent_id"]
        while parent_id:
            if parent_id in seen:
                row["topology_parent_id"] = None
                break
            seen.add(parent_id)
            parent_id = by_id[parent_id]["topology_parent_id"]
    child_counts = {}
    for row in topology_rows:
        parent_id = row["topology_parent_id"]
        if parent_id:
            child_counts[parent_id] = child_counts.get(parent_id, 0) + 1
    for row in topology_rows:
        row["topology_child_count"] = child_counts.get(row["topology_id"], 0)
        depth = 0
        parent_id = row["topology_parent_id"]
        while parent_id:
            depth += 1
            parent_id = by_id[parent_id]["topology_parent_id"]
        row["topology_depth"] = depth
    return topology_rows
