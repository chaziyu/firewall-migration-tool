"""Object override resolution for Cisco FMC bundles."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ...model import CiscoFTDConfig, CiscoFTDNetworkAddress, CiscoFTDNetworkAddressOverride
from .device_scope import DeviceScopeResolution


@dataclass(frozen=True)
class EffectiveOverrideValue:
    """Resolved value for a single object in a specific device (or domain) context."""

    object_id: str | None
    object_name: str | None
    base_value: Any
    domain_override_value: Any = None
    device_override_value: Any = None
    effective_value: Any = None
    status: str = "base"  # base | domain_override | device_override | incomplete_override_evidence
    evidence: tuple[str, ...] = ()


@dataclass(frozen=True)
class ResolvedObjectOverrides:
    """Base, domain override, device override, and per-device effective values for an object."""

    object_id: str | None
    object_name: str | None
    owner_domain_id: str | None
    owner_domain_name: str | None
    overridable: bool | None
    base_value: Any
    domain_overrides: tuple[dict[str, Any], ...] = ()
    device_overrides: tuple[dict[str, Any], ...] = ()
    effective_by_device: dict[str, EffectiveOverrideValue] = field(default_factory=dict)
    incomplete_reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class ObjectOverrideResolution:
    """Override resolution index across all network address objects."""

    objects: dict[str, ResolvedObjectOverrides] = field(default_factory=dict)
    overrides_collection_complete: bool = True
    unlinked_overrides: tuple[dict[str, Any], ...] = ()


def _override_collection_incomplete(config: CiscoFTDConfig) -> bool:
    if not config.collection_metadata.provided:
        return False
    override_parts = [
        part
        for part in config.collection_metadata.parts
        if "override" in part.name.casefold()
    ]
    if not override_parts:
        return False
    return any(not part.complete or part.status in {"FAILED", "PARTIAL"} for part in override_parts)


def _record_scope_key(record: Any) -> tuple[str | None, ...]:
    """Build a stable lookup namespace from typed ownership and archive scope."""
    scope = getattr(record, "source_scope", None)
    source_plane = getattr(record, "source_plane", None)
    if scope is not None:
        has_structured_scope = any(
            getattr(scope, name, None)
            for name in ("domain_id", "device_id", "archive_id", "revision")
        )
        return (
            str(source_plane) if source_plane else None,
            getattr(scope, "ownership", None),
            getattr(scope, "domain_id", None),
            getattr(scope, "device_id", None),
            getattr(scope, "archive_id", None),
            getattr(scope, "revision", None),
            None if has_structured_scope else getattr(scope, "source_context", None),
        )
    return (
        str(source_plane) if source_plane else None,
        getattr(record, "domain_id", None),
        getattr(record, "device_id", None),
        getattr(record, "source_context", None),
    )


def _same_parent_scope(address: CiscoFTDNetworkAddress, override: CiscoFTDNetworkAddressOverride) -> bool:
    if _record_scope_key(address) != _record_scope_key(override):
        return False
    address_owner = address.owner_domain_id
    override_owner = override.owner_domain_id
    return not (address_owner and override_owner and address_owner != override_owner)


def _same_explicit_id_namespace(
    address: CiscoFTDNetworkAddress,
    override: CiscoFTDNetworkAddressOverride,
) -> bool:
    """Keep explicit parent IDs inside one plane and, for archives, one revision."""
    if address.source_plane != override.source_plane:
        return False
    address_scope = address.source_scope
    override_scope = override.source_scope
    if any((address_scope.archive_id, address_scope.revision, override_scope.archive_id, override_scope.revision)):
        return (
            address_scope.archive_id == override_scope.archive_id
            and address_scope.revision == override_scope.revision
            and address_scope.source_context == override_scope.source_context
        )
    if address.source_plane in {"fmc-backup", "fmc-backup-lina"}:
        return address_scope.source_context == override_scope.source_context
    return True


def _resolve_parent(
    override: CiscoFTDNetworkAddressOverride,
    addr_by_id: dict[str, list[CiscoFTDNetworkAddress]],
    addr_by_name: dict[str, list[CiscoFTDNetworkAddress]],
) -> tuple[CiscoFTDNetworkAddress | None, str | None]:
    parent = override.parent
    if parent is None:
        return None, "parent_object_not_found"

    if parent.source_id:
        id_matches = addr_by_id.get(parent.source_id, [])
        if len(id_matches) == 1:
            if _same_explicit_id_namespace(id_matches[0], override):
                return id_matches[0], None
            return None, "parent_object_out_of_scope"
        if len(id_matches) > 1:
            scoped = [item for item in id_matches if _same_parent_scope(item, override)]
            if len(scoped) == 1:
                return scoped[0], None
            return None, "parent_object_ambiguous"

    if parent.name:
        name_matches = addr_by_name.get(parent.name, [])
        scoped = [item for item in name_matches if _same_parent_scope(item, override)]
        if len(scoped) == 1:
            return scoped[0], None
        if len(scoped) > 1:
            return None, "parent_object_ambiguous"
        if name_matches:
            return None, "parent_object_out_of_scope"
    return None, "parent_object_not_found"


def _logical_target_devices(
    target_id: str,
    device_scope: DeviceScopeResolution | None,
) -> set[str]:
    if device_scope is None:
        return {target_id}
    matched = set()
    if target_id in device_scope.devices:
        matched.add(target_id)
    for dev_id, view in device_scope.devices.items():
        if target_id in view.ha_pair_ids or target_id in view.cluster_ids or target_id in view.device_group_ids:
            matched.add(dev_id)
    return matched


def resolve_object_overrides(
    config: CiscoFTDConfig,
    device_scope: DeviceScopeResolution | None = None,
) -> ObjectOverrideResolution:
    """Resolve base, domain override, device override, and effective values independently."""
    collection_incomplete = _override_collection_incomplete(config)
    addr_by_id: dict[str, list[CiscoFTDNetworkAddress]] = {}
    addr_by_name: dict[str, list[CiscoFTDNetworkAddress]] = {}
    for addr in config.network_addresses:
        if addr.source_id:
            addr_by_id.setdefault(addr.source_id, []).append(addr)
        if addr.name:
            addr_by_name.setdefault(addr.name, []).append(addr)

    overrides_by_key: dict[str, list[CiscoFTDNetworkAddressOverride]] = {}
    unlinked: list[dict[str, Any]] = []

    for ovr in config.network_address_overrides:
        parent = ovr.parent
        matched_obj, match_reason = _resolve_parent(ovr, addr_by_id, addr_by_name)
        if matched_obj is None:
            unlinked.append(
                {
                    "override_id": ovr.source_id,
                    "parent_id": parent.source_id if parent else None,
                    "parent_name": parent.name if parent else None,
                    "reason": match_reason or "parent_object_not_found",
                }
            )
            continue
        key = matched_obj.source_id or matched_obj.name or ""
        overrides_by_key.setdefault(key, []).append(ovr)

    known_devices = sorted(device_scope.devices) if device_scope is not None else []
    resolved_objects: dict[str, ResolvedObjectOverrides] = {}

    for addr in config.network_addresses:
        key = addr.source_id or addr.name
        if not key:
            continue
        ovrs = overrides_by_key.get(key, [])
        domain_ovrs: list[dict[str, Any]] = []
        device_ovrs: list[dict[str, Any]] = []
        incomplete_reasons: list[str] = []

        if collection_incomplete and (addr.overridable is True or addr.override_metadata is not None or ovrs):
            incomplete_reasons.append("override_collection_incomplete")

        domain_ovr_by_domain: dict[str, Any] = {}
        device_ovr_by_dev: dict[str, Any] = {}

        for ovr in ovrs:
            target = ovr.target
            target_id = target.source_id if target else None
            if target is None or not target_id or ovr.value is None:
                incomplete_reasons.append("override_missing_target_or_value")
                continue
            scope_kind = ovr.override_scope
            if scope_kind == "domain":
                domain_ovrs.append({"target_id": target_id, "target_name": target.name, "value": ovr.value})
                domain_ovr_by_domain[target_id] = ovr.value
            elif scope_kind == "device":
                device_ovrs.append({"target_id": target_id, "target_name": target.name, "value": ovr.value})
                for dev_id in _logical_target_devices(target_id, device_scope):
                    device_ovr_by_dev[dev_id] = ovr.value
            else:
                # Unknown target type: treat as incomplete rather than guessing scope.
                incomplete_reasons.append("override_unknown_scope")

        effective_by_device: dict[str, EffectiveOverrideValue] = {}
        for dev_id in known_devices:
            dev_view = device_scope.devices[dev_id] if device_scope is not None else None
            dev_domain_id = (dev_view.domain_id if dev_view else None) or addr.owner_domain_id
            dom_val = domain_ovr_by_domain.get(dev_domain_id) if dev_domain_id else None
            dev_val = device_ovr_by_dev.get(dev_id)

            evidence: list[str] = []
            if incomplete_reasons:
                effective_by_device[dev_id] = EffectiveOverrideValue(
                    object_id=addr.source_id,
                    object_name=addr.name,
                    base_value=addr.value,
                    domain_override_value=dom_val,
                    device_override_value=dev_val,
                    effective_value=None,
                    status="incomplete_override_evidence",
                    evidence=tuple(incomplete_reasons),
                )
                continue

            if dev_val is not None:
                effective_val = dev_val
                status = "device_override"
                evidence.append("device_override_applied")
            elif dom_val is not None:
                effective_val = dom_val
                status = "domain_override"
                evidence.append("domain_override_applied")
            else:
                effective_val = addr.value
                status = "base"
                evidence.append("base_value_used")

            effective_by_device[dev_id] = EffectiveOverrideValue(
                object_id=addr.source_id,
                object_name=addr.name,
                base_value=addr.value,
                domain_override_value=dom_val,
                device_override_value=dev_val,
                effective_value=effective_val,
                status=status,
                evidence=tuple(evidence),
            )

        resolved_objects[key] = ResolvedObjectOverrides(
            object_id=addr.source_id,
            object_name=addr.name,
            owner_domain_id=addr.owner_domain_id,
            owner_domain_name=addr.owner_domain_name,
            overridable=addr.overridable,
            base_value=addr.value,
            domain_overrides=tuple(domain_ovrs),
            device_overrides=tuple(device_ovrs),
            effective_by_device=effective_by_device,
            incomplete_reasons=tuple(incomplete_reasons),
        )

    return ObjectOverrideResolution(
        objects=resolved_objects,
        overrides_collection_complete=not collection_incomplete,
        unlinked_overrides=tuple(unlinked),
    )
