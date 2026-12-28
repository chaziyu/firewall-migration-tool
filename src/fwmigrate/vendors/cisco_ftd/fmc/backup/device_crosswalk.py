"""Cross-reference explicit archived device UUIDs without choosing a device."""
from collections import defaultdict


def device_ownership_crosswalk(evidence, sensors, manager_links):
    policies, interfaces, ha, manager = (defaultdict(list) for _ in range(4))
    for row in evidence.get("device_records", ()):
        if uid := row.get("device_uuid"):
            policies[uid].append(row.get("policy_source_id"))
    for row in evidence.get("interface_records", ()):
        if uid := row.get("device_uuid"):
            interfaces[uid].append({key: row.get(key) for key in ("source_id", "domain_uuid", "zone_uuid")})
    for row in evidence.get("ha_records", ()):
        for uid, role in [(row.get("primary_uuid"), "PRIMARY"),
                          *((uid, "SECONDARY") for uid in row.get("secondary_uuids") or ())]:
            if uid:
                ha[uid].append({"source_id": row.get("source_id"), "configured_role": role})
    for row in manager_links:
        for field in ("device_uuid", "primary_uuid", "member_uuid"):
            if uid := row.get(field):
                manager[uid].append({"table": row["table"], "field": field,
                                     "policy_uuid": row.get("policy_uuid")})
    result = []
    for uid in sorted(policies.keys() | interfaces.keys() | ha.keys() | manager.keys()):
        status = ("POLICY_AND_INTERFACE" if policies[uid] and interfaces[uid] else
                  "POLICY_ONLY" if policies[uid] else "INTERFACE_ONLY" if interfaces[uid] else "MANAGER_OR_HA_ONLY")
        result.append({"device_uuid": uid, "status": status, "policy_ids": policies[uid],
                       "interfaces": interfaces[uid], "ha_associations": ha[uid],
                       "manager_sensor_observed": uid in sensors, "manager_links": manager[uid],
                       "revision_applicability_verified": False})
    return result
