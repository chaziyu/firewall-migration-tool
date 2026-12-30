"""Attach corroborated map edges without treating them as target definitions."""
from collections import Counter, defaultdict

from ...model.evidence.links import (
    CiscoFTDManagerLinkEvidence,
    CiscoFTDRevisionLinkEvidence,
)


def account_manager_domain_links(config, references):
    manager_evidence = (
        references if isinstance(references, CiscoFTDManagerLinkEvidence)
        else CiscoFTDManagerLinkEvidence.model_validate({"references": references})
    )
    archived = config.archived_device_evidence
    domains = archived.domain_records if archived else ()
    counts = Counter(row.source_id for row in domains if row.source_id)
    by_id = defaultdict(list)
    for row in manager_evidence.references:
        if row.table != "domain_control_info":
            continue
        for field in row.matched_domain_fields or ():
            if uid := getattr(row, field, None):
                by_id[uid].append({"table": row.table, "field": field,
                                   "domain_uuid": row.domain_uuid, "parent_uuid": row.parent_uuid,
                                   "scope": "MANAGER_BACKUP_UNVERIFIED_FOR_REVISION",
                                   "status": "AMBIGUOUS" if counts[uid] > 1 else "UUID_ID_CANDIDATE"})
    for domain in domains:
        if matches := by_id.get(domain.source_id):
            domain.manager_domain_candidates = matches
    if archived:
        config.set_archived_device_evidence(archived)


def account_revision_links(config, evidence, native_paths=None):
    revision_evidence = (
        evidence if isinstance(evidence, CiscoFTDRevisionLinkEvidence)
        else CiscoFTDRevisionLinkEvidence.model_validate(evidence)
    )
    maps = revision_evidence.maps
    tables_by_edge = defaultdict(list)
    compact = {}
    native_paths = native_paths or {}
    for table, info in maps.items():
        edges = info.matched_edges
        # Device-policy matches cannot corroborate an object reference.
        if table != "DEVICE_POLICY_MAP":
            for edge in edges:
                tables_by_edge[tuple(edge)].append(table)
        compact[table] = {
            key: value for key, value in info.model_dump(mode="python", exclude_unset=True).items()
            if key != "matched_edges"
        }
        compact[table]["matched_edge_count"] = len(edges)
        if table in {"OBJECT_OBJECT_MAP", "POLICY_OBJECT_MAP", "CSM_POLICY_OBJECT_MAP"}:
            compact[table]["source_field_match_counts"] = dict(Counter(
                path for edge in edges for path in native_paths.get(tuple(edge), ())))

    hierarchy_info = maps.get("DOMAIN_HIERARCHY")
    hierarchy = hierarchy_info.records if hierarchy_info else ()
    by_domain = defaultdict(list)
    for record in hierarchy:
        if uid := record.get("domain_uuid"):
            by_domain[uid].append(record)
    archived = config.archived_device_evidence
    if archived:
        for domain in archived.domain_records:
            if matches := by_domain.get(domain.source_id):
                domain.hierarchy_id_candidates = matches
        config.set_archived_device_evidence(archived)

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
    policies = (*config.access_control_policies, *config.prefilter_policies)
    policy_ids = {policy.source_id for policy in policies if policy.source_id}
    policy_candidates = defaultdict(list)
    for (owner, target), tables in tables_by_edge.items():
        if owner in policy_ids and (paths := native_paths.get((owner, target))):
            policy_candidates[owner].append({"target_uuid": target, "source_fields": sorted(paths),
                                             "tables": sorted(tables)})
    reference_rows = []
    for policy in policies:
        candidates = policy_candidates.get(policy.source_id, ())
        if candidates:
            policy.raw_extra["backup_map_reference_count"] = len(candidates)
            reference_rows.extend({"policy_uuid": policy.source_id, **row}
                                  for row in sorted(candidates, key=lambda row: row["target_uuid"]))
    config.set_policy_map_reference_candidates(reference_rows)
    for policy in config.access_control_policies:
        for rule in policy.rules or ():
            for field in ("source_zones", "destination_zones", "source_networks", "destination_networks",
                          "source_ports", "destination_ports"):
                for ref in getattr(rule, field) or ():
                    annotate(rule.source_id, ref, policy.source_id)
    result = revision_evidence.model_dump(mode="python", exclude_unset=True)
    result["maps"] = compact
    return result
