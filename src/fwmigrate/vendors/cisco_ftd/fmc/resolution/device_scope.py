"""Device scope and configuration applicability resolution for Cisco FMC bundles."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ...model import CiscoFTDConfig


def _extract_member_ids(container: dict[str, Any]) -> set[str]:
    ids: set[str] = set()
    for key in ("members", "devices", "slaveDevices"):
        entries = container.get(key)
        if isinstance(entries, list):
            for entry in entries:
                if isinstance(entry, dict) and entry.get("id"):
                    ids.add(str(entry["id"]))
    for key in ("primary", "secondary", "masterDevice"):
        entry = container.get(key)
        if isinstance(entry, dict) and entry.get("id"):
            ids.add(str(entry["id"]))
    return ids


def _record_scope_values(record: Any) -> tuple[str | None, str | None]:
    """Read device and domain ownership from typed provenance when present."""
    scope = getattr(record, "source_scope", None)
    if scope is not None:
        device_id = getattr(scope, "device_id", None)
        domain_id = getattr(scope, "domain_id", None)
        return (
            str(device_id) if device_id else None,
            str(domain_id) if domain_id else None,
        )
    attrs = getattr(record, "source_attributes", None)
    attrs = attrs if isinstance(attrs, dict) else {}
    device_id = getattr(record, "device_id", None) or attrs.get("device_id")
    domain_id = getattr(record, "domain_id", None) or attrs.get("domain_id")
    return (
        str(device_id) if device_id else None,
        str(domain_id) if domain_id else None,
    )


@dataclass(frozen=True)
class EffectiveDeviceView:
    """Effective configuration applicability for a single FTD device UUID."""

    device_id: str
    device_name: str | None = None
    model: str | None = None
    domain_id: str | None = None
    ha_pair_ids: tuple[str, ...] = ()
    cluster_ids: tuple[str, ...] = ()
    device_group_ids: tuple[str, ...] = ()
    applicable_access_policy_ids: tuple[str, ...] = ()
    applicable_nat_policy_ids: tuple[str, ...] = ()
    applicable_other_policy_ids: tuple[str, ...] = ()
    referenced_policy_ids: tuple[str, ...] = ()
    device_interface_ids: tuple[str, ...] = ()
    device_route_ids: tuple[str, ...] = ()
    device_virtual_router_ids: tuple[str, ...] = ()
    applicability_status: str = "unknown"
    unverified_reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class DeviceScopeResolution:
    """Two-view separation: full source inventory vs. per-device effective applicability."""

    scope_type: str = "unknown"
    domain_id: str | None = None
    selected_device_ids: tuple[str, ...] = ()
    devices: dict[str, EffectiveDeviceView] = field(default_factory=dict)
    unassigned_access_policy_ids: tuple[str, ...] = ()
    unassigned_nat_policy_ids: tuple[str, ...] = ()
    unverified_assignments: tuple[dict[str, Any], ...] = ()


def _collect_acp_dependencies(
    policy_ids: set[str],
    acp_by_id: dict[str, Any],
    inheritance_by_policy: dict[str, list[str]],
) -> tuple[set[str], set[str]]:
    """Expand inherited parent ACPs and collect referenced inspection/sub-policy IDs."""
    expanded_acps: set[str] = set()
    referenced_policies: set[str] = set()
    queue = list(policy_ids)
    while queue:
        pid = queue.pop(0)
        if pid in expanded_acps:
            continue
        expanded_acps.add(pid)
        policy = acp_by_id.get(pid)
        if policy is None:
            continue
        if policy.base_policy and policy.base_policy.source_id:
            queue.append(policy.base_policy.source_id)
        for parent_id in inheritance_by_policy.get(pid, ()):
            queue.append(parent_id)
        for field_name in ("prefilter_policy", "network_analysis_policy", "decryption_policy", "dns_policy", "identity_policy"):
            ref = getattr(policy, field_name, None)
            if ref is not None and ref.source_id:
                referenced_policies.add(ref.source_id)
        for rule in policy.rules or ():
            for field_name in ("intrusion_policy", "file_policy", "variable_set"):
                ref = getattr(rule, field_name, None)
                if ref is not None and ref.source_id:
                    referenced_policies.add(ref.source_id)
    return expanded_acps, referenced_policies


def resolve_device_scopes(config: CiscoFTDConfig) -> DeviceScopeResolution:
    """Resolve device-specific applicability without mutating source inventory."""
    meta = config.source_metadata if isinstance(config.source_metadata, dict) else {}
    scope_meta = meta.get("scope") if isinstance(meta.get("scope"), dict) else {}
    scope_type = str(scope_meta.get("type") or ("domain" if meta.get("devices") else "unknown"))
    domain_id = str(scope_meta.get("domain_id") or meta.get("domain_id") or "") or None
    selected_device_ids = tuple(str(d) for d in (scope_meta.get("device_ids") or ()) if d)

    device_index: dict[str, dict[str, Any]] = {}
    for dev in meta.get("devices") or ():
        if isinstance(dev, dict) and dev.get("id"):
            dev_id = str(dev["id"])
            device_index[dev_id] = {
                "device_id": dev_id,
                "device_name": dev.get("name"),
                "model": dev.get("model"),
                "domain_id": dev.get("domain_id") or domain_id,
            }
    for collection in (
        config.source_interfaces,
        config.routes,
        config.virtual_routers,
        config.policy_based_routes,
        config.ecmp_zones,
    ):
        for item in collection:
            dev_id, record_domain_id = _record_scope_values(item)
            if dev_id and str(dev_id) not in device_index:
                device_index[str(dev_id)] = {
                    "device_id": str(dev_id),
                    "device_name": (item.source_attributes or {}).get("device_name"),
                    "model": None,
                    "domain_id": record_domain_id or domain_id,
                }

    logical_members: dict[str, set[str]] = {}
    dev_ha: dict[str, list[str]] = {dev_id: [] for dev_id in device_index}
    dev_clusters: dict[str, list[str]] = {dev_id: [] for dev_id in device_index}
    dev_groups: dict[str, list[str]] = {dev_id: [] for dev_id in device_index}

    for container_key, target_map in (
        ("ha_pairs", dev_ha),
        ("clusters", dev_clusters),
        ("device_groups", dev_groups),
    ):
        for item in meta.get(container_key) or ():
            if not isinstance(item, dict) or not item.get("id"):
                continue
            cid = str(item["id"])
            members = _extract_member_ids(item)
            logical_members[cid] = members
            for member_id in members:
                target_map.setdefault(member_id, []).append(cid)
                if member_id not in device_index:
                    device_index[member_id] = {
                        "device_id": member_id,
                        "device_name": None,
                        "model": None,
                        "domain_id": domain_id,
                    }

    dev_acp: dict[str, set[str]] = {dev_id: set() for dev_id in device_index}
    dev_nat: dict[str, set[str]] = {dev_id: set() for dev_id in device_index}
    dev_other: dict[str, set[str]] = {dev_id: set() for dev_id in device_index}
    dev_unverified: dict[str, list[str]] = {dev_id: [] for dev_id in device_index}
    unverified_assignments: list[dict[str, Any]] = []

    for assignment in config.policy_assignments:
        policy = assignment.policy
        policy_id = policy.source_id if policy is not None else None
        if not policy_id:
            unverified_assignments.append({"assignment_id": assignment.source_id, "reason": "missing_policy_id"})
            continue
        targets = assignment.targets or ()
        if not targets:
            unverified_assignments.append(
                {"assignment_id": assignment.source_id, "policy_id": policy_id, "reason": "missing_targets"}
            )
            continue
        policy_type = str(policy.source_type or "").casefold()
        for target in targets:
            tid = target.source_id
            if not tid:
                unverified_assignments.append(
                    {"assignment_id": assignment.source_id, "policy_id": policy_id, "reason": "missing_target_id"}
                )
                continue
            if tid in device_index:
                matched_devices = {tid}
            elif tid in logical_members:
                matched_devices = logical_members[tid]
                if not matched_devices:
                    unverified_assignments.append(
                        {"assignment_id": assignment.source_id, "policy_id": policy_id, "target_id": tid, "reason": "empty_logical_target"}
                    )
                    continue
            else:
                unverified_assignments.append(
                    {"assignment_id": assignment.source_id, "policy_id": policy_id, "target_id": tid, "reason": "unknown_target"}
                )
                continue
            for dev_id in matched_devices:
                if "accesspolicy" in policy_type:
                    dev_acp.setdefault(dev_id, set()).add(policy_id)
                elif "natpolicy" in policy_type:
                    dev_nat.setdefault(dev_id, set()).add(policy_id)
                else:
                    dev_other.setdefault(dev_id, set()).add(policy_id)

    acp_by_id = {p.source_id: p for p in config.access_control_policies if p.source_id}
    inheritance_by_policy: dict[str, list[str]] = {}
    for inh in config.access_policy_inheritance_settings:
        if inh.policy_id and inh.base_policy and inh.base_policy.source_id:
            inheritance_by_policy.setdefault(inh.policy_id, []).append(inh.base_policy.source_id)

    if not config.policy_assignments and (config.access_control_policies or config.nat_policies):
        for dev_id in device_index:
            dev_unverified[dev_id].append("policy_assignments_missing")

    devices: dict[str, EffectiveDeviceView] = {}
    assigned_acp_all: set[str] = set()
    assigned_nat_all: set[str] = set()

    for dev_id, info in sorted(device_index.items()):
        expanded_acp, referenced_policies = _collect_acp_dependencies(
            dev_acp.get(dev_id, set()), acp_by_id, inheritance_by_policy
        )
        nat_ids = dev_nat.get(dev_id, set())
        other_ids = dev_other.get(dev_id, set())
        assigned_acp_all.update(expanded_acp)
        assigned_nat_all.update(nat_ids)

        if_ids = tuple(
            item.source_id or item.name or ""
            for item in config.source_interfaces
            if _record_scope_values(item)[0] == dev_id
            and (item.source_id or item.name)
        )
        route_ids = tuple(
            item.source_id or item.name or ""
            for item in config.routes
            if _record_scope_values(item)[0] == dev_id
            and (item.source_id or item.name)
        )
        vr_ids = tuple(
            item.source_id or item.name or ""
            for item in config.virtual_routers
            if _record_scope_values(item)[0] == dev_id
            and (item.source_id or item.name)
        )

        reasons = tuple(dev_unverified.get(dev_id, ()))
        if unverified_assignments and not (expanded_acp or nat_ids or other_ids):
            reasons = (*reasons, "unverified_policy_assignments")
        status = "unknown" if reasons else "applicable"

        devices[dev_id] = EffectiveDeviceView(
            device_id=dev_id,
            device_name=info.get("device_name"),
            model=info.get("model"),
            domain_id=info.get("domain_id"),
            ha_pair_ids=tuple(sorted(dev_ha.get(dev_id, ()))),
            cluster_ids=tuple(sorted(dev_clusters.get(dev_id, ()))),
            device_group_ids=tuple(sorted(dev_groups.get(dev_id, ()))),
            applicable_access_policy_ids=tuple(sorted(expanded_acp)),
            applicable_nat_policy_ids=tuple(sorted(nat_ids)),
            applicable_other_policy_ids=tuple(sorted(other_ids)),
            referenced_policy_ids=tuple(sorted(referenced_policies)),
            device_interface_ids=if_ids,
            device_route_ids=route_ids,
            device_virtual_router_ids=vr_ids,
            applicability_status=status,
            unverified_reasons=reasons,
        )

    unassigned_acp = tuple(
        sorted(p.source_id for p in config.access_control_policies if p.source_id and p.source_id not in assigned_acp_all)
    )
    unassigned_nat = tuple(
        sorted(p.source_id for p in config.nat_policies if p.source_id and p.source_id not in assigned_nat_all)
    )

    return DeviceScopeResolution(
        scope_type=scope_type,
        domain_id=domain_id,
        selected_device_ids=selected_device_ids,
        devices=devices,
        unassigned_access_policy_ids=unassigned_acp,
        unassigned_nat_policy_ids=unassigned_nat,
        unverified_assignments=tuple(unverified_assignments),
    )
