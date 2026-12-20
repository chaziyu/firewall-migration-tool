"""Attach corroborated map edges without treating them as target definitions."""
from collections import defaultdict


def account_revision_links(config, evidence):
    maps = evidence.get("maps", {})
    tables_by_edge = defaultdict(list)
    compact = {}
    for table, info in maps.items():
        edges = info.get("matched_edges", [])
        # Device-policy matches cannot corroborate an object reference.
        if table != "DEVICE_POLICY_MAP":
            for edge in edges:
                tables_by_edge[tuple(edge)].append(table)
        compact[table] = {key: value for key, value in info.items() if key != "matched_edges"}
        compact[table]["matched_edge_count"] = len(edges)

    def annotate(owner_id, ref, alternate_owner=None):
        if not ref.source_id:
            return
        tables = set(tables_by_edge.get((owner_id, ref.source_id), ()))
        if alternate_owner:
            tables.update(tables_by_edge.get((alternate_owner, ref.source_id), ()))
        if tables:
            ref.source_attributes["backup_link_tables"] = sorted(tables)

    for group in (*config.network_groups, *config.port_object_groups):
        if group.source_plane == "fmc-backup":
            for ref in group.members or ():
                annotate(group.source_id, ref)
    for policy in config.access_control_policies:
        for rule in policy.rules or ():
            for field in ("source_zones", "destination_zones", "source_networks", "destination_networks",
                          "source_ports", "destination_ports"):
                for ref in getattr(rule, field) or ():
                    annotate(rule.source_id, ref, policy.source_id)
    return {**evidence, "maps": compact}
