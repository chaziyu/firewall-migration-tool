"""Device and policy scope resolution helpers for Cisco FMC collection."""

import re

from ....contracts import CollectionError


def is_valid_resource_id(value):
    """Return True when value is a safe FMC resource identifier."""
    return re.fullmatch(r"[A-Za-z0-9_-]+", str(value or "")) is not None


def scope_for_part_name(part_name):
    """Classify a collection part name as domain-scoped or device-scoped."""
    return "domain" if not part_name.startswith("device/") else "device"


def _extract_member_ids(container):
    """Extract member device UUIDs from a device group, HA pair, or cluster record."""
    ids = set()
    for key in ("members", "devices", "slaveDevices"):
        entries = container.get(key)
        if isinstance(entries, list):
            for entry in entries:
                if isinstance(entry, dict) and is_valid_resource_id(entry.get("id")):
                    ids.add(entry["id"])
    for key in ("primary", "secondary", "masterDevice"):
        entry = container.get(key)
        if isinstance(entry, dict) and is_valid_resource_id(entry.get("id")):
            ids.add(entry["id"])
    return ids


def resolve_collection_scope(
    options,
    *,
    domain,
    devices,
    device_groups=(),
    ha_pairs=(),
    clusters=(),
    policy_assignments=(),
):
    """Resolve domain-wide or device-scoped collection targets and assigned policies."""
    raw_scope = str(options.get("scope") or "").strip().lower()
    raw_device_ids = options.get("device_ids")
    single_device = str(options.get("device_id") or "").strip()

    requested_ids = []
    if isinstance(raw_device_ids, (list, tuple)):
        requested_ids.extend(str(item).strip() for item in raw_device_ids if str(item).strip())
    if single_device and single_device not in requested_ids:
        requested_ids.append(single_device)

    if not requested_ids and raw_scope != "device":
        return {
            "type": "domain",
            "domain_id": domain["id"],
            "device_ids": [str(d["id"]) for d in devices if is_valid_resource_id(d.get("id"))],
            "expanded_device_ids": None,
            "device_group_ids": [],
            "ha_pair_ids": [],
            "cluster_ids": [],
            "assigned_access_policy_ids": None,
            "assigned_nat_policy_ids": None,
            "assigned_other_policy_ids": None,
            "unverified_applicability": [],
        }

    if not requested_ids:
        raise CollectionError("Select an FTD device UUID when using device-scoped collection.")

    known_devices = {str(d["id"]): d for d in devices if is_valid_resource_id(d.get("id"))}
    known_ha = {str(h["id"]): h for h in ha_pairs if is_valid_resource_id(h.get("id"))}
    known_clusters = {str(c["id"]): c for c in clusters if is_valid_resource_id(c.get("id"))}

    for dev_id in requested_ids:
        if not is_valid_resource_id(dev_id):
            raise CollectionError("Invalid FTD device identifier.")
        if dev_id not in known_devices and dev_id not in known_ha and dev_id not in known_clusters:
            raise CollectionError(f"Selected FTD device '{dev_id}' was not found in domain '{domain['name']}'.")

    expanded_ids = set()
    for dev_id in requested_ids:
        if dev_id in known_devices:
            expanded_ids.add(dev_id)
        if dev_id in known_ha:
            expanded_ids.update(_extract_member_ids(known_ha[dev_id]))
        if dev_id in known_clusters:
            expanded_ids.update(_extract_member_ids(known_clusters[dev_id]))

    ha_pair_ids = []
    for ha in ha_pairs:
        ha_id = str(ha.get("id", ""))
        members = _extract_member_ids(ha)
        if is_valid_resource_id(ha_id) and (ha_id in requested_ids or expanded_ids & members):
            ha_pair_ids.append(ha_id)
            expanded_ids.update(members)

    cluster_ids = []
    for cluster in clusters:
        cluster_id = str(cluster.get("id", ""))
        members = _extract_member_ids(cluster)
        if is_valid_resource_id(cluster_id) and (cluster_id in requested_ids or expanded_ids & members):
            cluster_ids.append(cluster_id)
            expanded_ids.update(members)

    device_group_ids = []
    for group in device_groups:
        group_id = str(group.get("id", ""))
        members = _extract_member_ids(group)
        if is_valid_resource_id(group_id) and (expanded_ids & members):
            device_group_ids.append(group_id)

    target_ids = expanded_ids | set(ha_pair_ids) | set(cluster_ids) | set(device_group_ids)
    assigned_access = set()
    assigned_nat = set()
    assigned_other = set()
    unverified = []

    for assignment in policy_assignments:
        targets = assignment.get("targets")
        if not isinstance(targets, list):
            continue
        matched = any(
            isinstance(target, dict) and str(target.get("id", "")) in target_ids
            for target in targets
        )
        if not matched:
            continue
        policy = assignment.get("policy")
        if not isinstance(policy, dict) or not is_valid_resource_id(policy.get("id")):
            unverified.append("policy_assignment_missing_policy_id")
            continue
        policy_id = str(policy["id"])
        policy_type = str(policy.get("type") or "").casefold()
        if "accesspolicy" in policy_type:
            assigned_access.add(policy_id)
        elif "natpolicy" in policy_type:
            assigned_nat.add(policy_id)
        else:
            assigned_other.add(policy_id)

    return {
        "type": "device",
        "domain_id": domain["id"],
        "device_ids": requested_ids,
        "expanded_device_ids": sorted(expanded_ids),
        "device_group_ids": sorted(device_group_ids),
        "ha_pair_ids": sorted(ha_pair_ids),
        "cluster_ids": sorted(cluster_ids),
        "assigned_access_policy_ids": assigned_access,
        "assigned_nat_policy_ids": assigned_nat,
        "assigned_other_policy_ids": assigned_other,
        "unverified_applicability": unverified,
    }


def collect_referenced_policy_ids(access_policies):
    """Collect referenced IPS, file, DNS, and decryption policy IDs from access policies."""
    referenced = set()

    def _walk(node):
        if isinstance(node, dict):
            node_id = node.get("id")
            node_type = str(node.get("type") or "").casefold()
            if is_valid_resource_id(node_id) and any(
                token in node_type for token in ("intrusionpolicy", "filepolicy", "dnspolicy", "decryptionpolicy", "prefilterpolicy")
            ):
                referenced.add(str(node_id))
            for val in node.values():
                _walk(val)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(access_policies)
    return referenced
