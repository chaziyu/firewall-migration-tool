"""Cross-reference explicit archived device UUIDs without choosing a device."""
from collections import Counter, defaultdict

from ...model.evidence.device import CiscoFTDArchivedDeviceEvidence
from ...model.evidence.links import CiscoFTDManagerLinkCandidate, CiscoFTDRevisionLinkEvidence


def revision_policy_candidates(config, evidence):
    """Join a revision's map to observed policy IDs without claiming deployment."""
    if not isinstance(evidence, CiscoFTDRevisionLinkEvidence):
        evidence = CiscoFTDRevisionLinkEvidence.model_validate(evidence)
    table = evidence.maps.get("DEVICE_POLICY_MAP")
    if table is None:
        return {}
    manager = table.manager_crosswalk or {}
    encoding = table.candidate_encoding or manager.get("map_encoding_candidate")
    if encoding not in {"network", "little"}:
        return {}
    policies = defaultdict(list)
    for kind, collection in (
        ("FirewallPolicy", config.access_control_policies), ("IntrusionPolicy", config.intrusion_policies),
        ("Snort3NetworkAnalysisPolicy", config.network_analysis_policies), ("DNSPolicy", config.dns_policies),
        ("PrefilterPolicy", config.prefilter_policies), ("IdentityPolicy", config.identity_policies),
        ("FilePolicy", config.file_policies), ("DecryptionPolicy", config.decryption_policies),
    ):
        for item in collection:
            if item.source_id:
                policies[item.source_id].append({"type": kind, "name": item.name})
    archived = config.archived_device_evidence
    for row in archived.device_records if archived else ():
        if uid := row.policy_source_id:
            policies[uid].append({"type": "NGFWPolicy", "name": None})
    counts = Counter((row.device_uuid, row.policy_uuid) for row in evidence.links)
    manager_tables = defaultdict(set)
    device_sources = defaultdict(set)
    observed_devices = {}
    if manager.get("map_encoding_candidate") == encoding:
        manager_rows = manager.get("records", ())
        for pair, count in Counter((row["device_uuid"], row["policy_uuid"]) for row in manager_rows).items():
            counts[pair] = count
        for row in manager_rows:
            pair = row["device_uuid"], row["policy_uuid"]
            manager_tables[pair].update(row["manager_tables"])
            device_sources[pair].update(row.get("manager_device_sources", ()))
            observed_devices[pair] = row["device_observed_in_revision"]
    result = defaultdict(list)
    for (device, policy), count in counts.items():
        if not device or not policy:
            continue
        definitions = policies.get(policy, [])
        result[device].append({
            "policy_uuid": policy, "encoding_candidate": encoding, "map_row_count": count,
            "status": "AMBIGUOUS_POLICY_ID" if len(definitions) > 1 else
                      "POLICY_ID_CANDIDATE" if definitions else "POLICY_NOT_OBSERVED",
            "policy_definitions": definitions, "deployment_verified": False,
            "device_observed_in_revision": observed_devices.get((device, policy), True),
            "manager_pair_tables": sorted(manager_tables[device, policy]),
            "manager_device_sources": sorted(device_sources[device, policy]),
        })
    return dict(result)


def device_ownership_crosswalk(evidence, sensors, manager_links, revision_policies=None):
    if not isinstance(evidence, CiscoFTDArchivedDeviceEvidence):
        evidence = CiscoFTDArchivedDeviceEvidence.model_validate(evidence)
    policies, interfaces, ha, manager = (defaultdict(list) for _ in range(4))
    ha_records = defaultdict(list)
    policy_ha = defaultdict(list)
    for row in evidence.ha_records:
        if uid := row.source_id:
            ha_records[uid].append(row)
    for row in evidence.device_records:
        if uid := row.device_uuid:
            policies[uid].append(row.policy_source_id)
            if ref := row.ha_record_uuid:
                matches = ha_records[ref]
                roles = []
                if len(matches) == 1:
                    match = matches[0]
                    if match.primary_uuid == uid:
                        roles.append("PRIMARY")
                    if uid in (match.secondary_uuids or ()):
                        roles.append("SECONDARY")
                policy_ha[uid].append({
                    "policy_source_id": row.policy_source_id, "ha_record_uuid": ref,
                    "record_count": len(matches),
                    "status": ("HA_RECORD_CANDIDATE" if len(matches) == 1 else
                               "HA_RECORD_AMBIGUOUS" if matches else "HA_RECORD_NOT_OBSERVED"),
                    "membership_candidates": roles, "live_state_verified": False,
                })
    for row in evidence.interface_records:
        if uid := row.device_uuid:
            interfaces[uid].append({
                "source_id": row.source_id, "domain_uuid": row.domain_uuid, "zone_uuid": row.zone_uuid,
            })
    for row in evidence.ha_records:
        for uid, role in [(row.primary_uuid, "PRIMARY"),
                          *((uid, "SECONDARY") for uid in row.secondary_uuids or ())]:
            if uid:
                ha[uid].append({"source_id": row.source_id, "configured_role": role})
    for raw_row in manager_links:
        row = raw_row if isinstance(raw_row, CiscoFTDManagerLinkCandidate) else (
            CiscoFTDManagerLinkCandidate.model_validate(raw_row)
        )
        for field in ("device_uuid", "primary_uuid", "member_uuid"):
            if uid := getattr(row, field):
                manager[uid].append({"table": row.table, "field": field,
                                     "policy_uuid": row.policy_uuid})
    result = []
    revision_policies = revision_policies or {}
    for uid in sorted(policies.keys() | interfaces.keys() | ha.keys() | manager.keys() | revision_policies.keys()):
        status = ("POLICY_AND_INTERFACE" if policies[uid] and interfaces[uid] else
                  "POLICY_ONLY" if policies[uid] else "INTERFACE_ONLY" if interfaces[uid] else "MANAGER_OR_HA_ONLY")
        if not policies[uid] and not interfaces[uid] and revision_policies.get(uid):
            status = "REVISION_MAP_CANDIDATE"
        result.append({"device_uuid": uid, "status": status, "policy_ids": policies[uid],
                       "interfaces": interfaces[uid], "ha_associations": ha[uid],
                       "policy_ha_candidates": policy_ha[uid],
                       "manager_sensor_observed": uid in sensors, "manager_links": manager[uid],
                       "revision_policy_candidates": revision_policies.get(uid, []),
                       "revision_applicability_verified": False})
    return result
