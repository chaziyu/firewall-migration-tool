"""Resolve observed VMS group nesting without expanding or merging source planes."""
from collections import Counter, defaultdict
from dataclasses import dataclass, field


@dataclass(frozen=True)
class SnapshotGroupGraph:
    groups: dict[str, dict] = field(default_factory=dict)
    cycle_edges: frozenset[tuple[str, str]] = frozenset()


def _components(edges, reverse):
    """Iterative Kosaraju traversal keeps deeply nested groups off the call stack."""
    visited, order = set(), []
    for start in edges:
        if start in visited:
            continue
        visited.add(start)
        stack = [(start, iter(edges[start]))]
        while stack:
            node, children = stack[-1]
            child = next(children, None)
            if child is None:
                order.append(node)
                stack.pop()
            elif child not in visited:
                visited.add(child)
                stack.append((child, iter(edges[child])))
    components = {}
    for start in reversed(order):
        if start in components:
            continue
        components[start] = start
        pending = [start]
        while pending:
            for parent in reverse[pending.pop()]:
                if parent not in components:
                    components[parent] = start
                    pending.append(parent)
    return components


def _ancestors(seeds, reverse):
    found, pending = set(seeds), list(seeds)
    while pending:
        for parent in reverse[pending.pop()]:
            if parent not in found:
                found.add(parent)
                pending.append(parent)
    return found


def build_snapshot_group_graph(inventory):
    if inventory is None:
        return SnapshotGroupGraph()
    objects = [item for collection in (
        inventory.network_addresses, inventory.network_groups, inventory.protocol_port_objects,
        inventory.port_object_groups, inventory.security_zones, inventory.other_objects,
    ) for item in collection]
    identities = Counter(item.source_id for item in objects if item.source_id)
    groups = [*inventory.network_groups, *inventory.port_object_groups,
              *(item for item in inventory.other_objects
                if item.source_attributes.get("native_type") == "AAAGroupServer")]
    unique = {item.source_id: item for item in groups if item.source_id and identities[item.source_id] == 1}
    edges = {uid: set() for uid in unique}
    reverse = defaultdict(set)
    results, partial = {}, set()
    for item in groups:
        uid = item.source_id
        if not uid:
            continue
        if uid not in unique:
            results[uid] = {"status": "AMBIGUOUS_ID"}
            continue
        members = item.members or ()
        unresolved = 0
        for ref in members:
            target = ref.source_id
            if ref.source_attributes.get("status") != "RESOLVED" or not target or identities[target] != 1:
                unresolved += 1
            elif target in unique:
                edges[uid].add(target)
                reverse[target].add(uid)
        omitted = item.raw_extra.get("omitted_members", 0)
        if unresolved or omitted is None or omitted or item.raw_extra.get("unverified_literal_count", 0):
            partial.add(uid)
        results[uid] = {"member_count": len(members), "unresolved_direct": unresolved,
                        "omitted_members": omitted, "nested_group_count": len(edges[uid])}
    component = _components(edges, reverse)
    cycle_edges = frozenset((uid, target) for uid, targets in edges.items() for target in targets
                            if component[uid] == component[target])
    cyclic = {uid for uid, _ in cycle_edges}
    reaches_cycle = _ancestors(cyclic, reverse)
    reaches_partial = _ancestors(partial, reverse)
    for uid in unique:
        results[uid]["status"] = ("CYCLE" if uid in cyclic else "REACHES_CYCLE" if uid in reaches_cycle
                                  else "PARTIAL" if uid in reaches_partial else "OBSERVED_LINKS_RESOLVED")
    return SnapshotGroupGraph(results, cycle_edges)
