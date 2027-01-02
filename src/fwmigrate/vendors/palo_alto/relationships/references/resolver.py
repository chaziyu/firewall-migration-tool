"""Centralized PAN-OS reference resolver and shadowing detector."""

from __future__ import annotations

from functools import partial

from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity
from ...identity import source_identity
from ..scopes import assigned_device_group_identity, scope_device_identity
from .index import ReferenceIndex
from .models import (
    PANReferenceResolution,
    PANShadowedObject,
    PREDEFINED_IP_EDLS,
    PREDEFINED_PROFILES,
    PREDEFINED_REGIONS,
    PREDEFINED_SERVICES,
    PROFILE_FAMILIES,
    SPECIAL_VALUES,
    is_address_literal,
)


def resolve_reference(
    index: ReferenceIndex,
    owner,
    field: str,
    name: str,
    families: tuple[str, ...],
    *,
    owner_family: str,
    source_only: bool = False,
    owner_identity: tuple | None = None,
) -> PANReferenceResolution:
    """Resolve a single PAN-OS reference value against the unified ReferenceIndex."""
    owner_path = getattr(owner, "source_path", None)
    resolution = partial(
        PANReferenceResolution,
        owner_identity=source_identity(owner) if owner_identity is None else owner_identity,
        owner_source_record_id=getattr(owner, "source_record_id", None),
    )
    if name in SPECIAL_VALUES:
        return resolution(
            "SOURCE_ONLY",
            owner.name,
            field,
            name,
            families[0],
            owner.scope,
            resolution_reason="PAN-OS special value",
            owner_family=owner_family,
            owner_source_path=owner_path,
            classification="special-value",
        )
    if source_only:
        return resolution(
            "SOURCE_ONLY",
            owner.name,
            field,
            name,
            families[0],
            owner.scope,
            resolution_reason="typed source coverage is not authoritative",
            owner_family=owner_family,
            owner_source_path=owner_path,
            classification="source-only-object",
            reason_code="EXTRACTION_INCOMPLETE",
        )

    if owner.scope is not None:
        scope_identity = pan_scope_identity(owner.scope)
        assigned = (
            assigned_device_group_identity(owner.scope, index.hierarchy)
            if owner.scope.kind == "vsys" and owner.scope.device_group
            else scope_identity if owner.scope.kind == "device-group" else None
        )
        hierarchy_unknown = (
            owner.scope.kind == "vsys"
            and bool(owner.scope.device_group)
            and assigned is None
        ) or (
            assigned is not None
            and not index.hierarchy.is_complete(assigned)
        )
        if hierarchy_unknown:
            return resolution(
                "AMBIGUOUS",
                owner.name,
                field,
                name,
                families[0],
                owner.scope,
                resolution_reason="device-group assignment or inheritance hierarchy is incomplete",
                owner_family=owner_family,
                owner_source_path=owner_path,
                classification="incomplete-scope",
                reason_code="INCOMPLETE_HIERARCHY",
            )

    # Explicit visible source state takes precedence over predefined PAN-OS tokens.
    candidates = index.visible_candidates(families, name, owner.scope)
    if len(candidates) == 1:
        target = candidates[0]
        if not target.typed:
            reason = (
                "source-only PAN-OS region object"
                if target.family == "region"
                else "visible source object lacks typed extraction"
            )
            return resolution(
                "SOURCE_ONLY", owner.name, field, name, target.family, owner.scope,
                target.scope, target.source_path, reason, owner_family, owner_path,
                classification="source-only-object", target_source_record_id=target.source_record_id,
                reason_code="EXTRACTION_INCOMPLETE" if target.family != "region" else None,
            )
        return resolution(
            "RESOLVED",
            owner.name,
            field,
            name,
            target.family,
            owner.scope,
            target.scope,
            target.source_path,
            "one visible candidate",
            owner_family,
            owner_path,
            classification="configured-object",
            target_source_record_id=target.source_record_id,
        )
    if len(candidates) > 1:
        return resolution(
            "AMBIGUOUS",
            owner.name,
            field,
            name,
            families[0],
            owner.scope,
            resolution_reason="multiple visible candidates across typed and source-only evidence; precedence is not explicitly extracted",
            owner_family=owner_family,
            owner_source_path=owner_path,
            classification="ambiguous",
            reason_code="OBJECT_PRECEDENCE_UNKNOWN",
        )

    if families[0] == "address" and is_address_literal(name):
        return resolution(
            "SOURCE_ONLY",
            owner.name,
            field,
            name,
            "address",
            owner.scope,
            resolution_reason="PAN-OS address literal",
            owner_family=owner_family,
            owner_source_path=owner_path,
            classification="literal",
        )
    if families[0] == "address" and name in PREDEFINED_IP_EDLS:
        return resolution(
            "SOURCE_ONLY",
            owner.name,
            field,
            name,
            "address",
            owner.scope,
            resolution_reason="PAN-OS predefined IP external dynamic list; version, content and license availability are unverified",
            owner_family=owner_family,
            owner_source_path=owner_path,
            classification="predefined-object",
        )
    if families[0] == "vulnerability-profile" and name in {"default", "strict"}:
        return resolution(
            "SOURCE_ONLY",
            owner.name,
            field,
            name,
            "vulnerability-profile",
            owner.scope,
            resolution_reason="PAN-OS predefined vulnerability profile; effective content is not extracted",
            owner_family=owner_family,
            owner_source_path=owner_path,
            classification="predefined-object",
        )
    if families[0].endswith("-profile") and name in PREDEFINED_PROFILES:
        return resolution(
            "SOURCE_ONLY",
            owner.name,
            field,
            name,
            families[0],
            owner.scope,
            resolution_reason="PAN-OS predefined profile; effective content is not extracted",
            owner_family=owner_family,
            owner_source_path=owner_path,
            classification="predefined-object",
        )
    if families[0] == "address" and name in PREDEFINED_REGIONS:
        return resolution(
            "SOURCE_ONLY",
            owner.name,
            field,
            name,
            "region",
            owner.scope,
            resolution_reason="PAN-OS predefined country region",
            owner_family=owner_family,
            owner_source_path=owner_path,
            classification="predefined-object",
        )
    if families[0] == "service" and name in PREDEFINED_SERVICES:
        return resolution(
            "SOURCE_ONLY",
            owner.name,
            field,
            name,
            "service",
            owner.scope,
            resolution_reason="PAN-OS predefined service",
            owner_family=owner_family,
            owner_source_path=owner_path,
            classification="predefined-object",
        )
    return resolution(
        "UNRESOLVED",
        owner.name,
        field,
        name,
        families[0],
        owner.scope,
        resolution_reason="no visible typed or source-only PAN-OS object",
        owner_family=owner_family,
        owner_source_path=owner_path,
        classification="unresolved",
    )


def resolve_interface_reference(
    index: ReferenceIndex,
    owner,
    field: str,
    name: str,
    *,
    owner_family: str,
) -> PANReferenceResolution:
    """Resolve an interface reference by scope visibility or explicit VSYS import."""
    owner_path = getattr(owner, "source_path", None)
    resolution = partial(
        PANReferenceResolution,
        owner_identity=source_identity(owner),
        owner_source_record_id=getattr(owner, "source_record_id", None),
    )
    if name == "any":
        return resolution(
            "SOURCE_ONLY",
            owner.name,
            field,
            name,
            "interface",
            owner.scope,
            resolution_reason="PAN-OS special value",
            owner_family=owner_family,
            owner_source_path=owner_path,
            classification="special-value",
        )
    direct = index.interface_candidates(name, owner.scope)
    if len(direct) == 1:
        target = direct[0]
        return resolution(
            "RESOLVED",
            owner.name,
            field,
            name,
            "interface",
            owner.scope,
            target.scope,
            target.source_path,
            "one visible candidate",
            owner_family,
            owner_path,
            classification="configured-object",
            target_source_record_id=getattr(target, "source_record_id", None),
        )
    if len(direct) > 1:
        return resolution(
            "AMBIGUOUS",
            owner.name,
            field,
            name,
            "interface",
            owner.scope,
            resolution_reason="multiple visible interface candidates",
            owner_family=owner_family,
            owner_source_path=owner_path,
            classification="ambiguous",
        )
    if scope_device_identity(owner.scope) is None:
        return resolution(
            "SOURCE_ONLY",
            owner.name,
            field,
            name,
            "interface",
            owner.scope,
            resolution_reason="interface ownership requires explicit device context",
            owner_family=owner_family,
            owner_source_path=owner_path,
            classification="unscoped",
        )
    return resolution(
        "UNRESOLVED",
        owner.name,
        field,
        name,
        "interface",
        owner.scope,
        resolution_reason="no interface is visible in this scope or explicitly imported into its VSYS",
        owner_family=owner_family,
        owner_source_path=owner_path,
        classification="unresolved",
    )


def resolve_zone_protection_reference(
    index: ReferenceIndex, zone, name: str
) -> PANReferenceResolution:
    """Resolve a zone-protection profile within scope or on the same explicit device."""
    result = resolve_reference(
        index, zone, "zone_protection_profile", name, ("zone-protection-profile",), owner_family="zone"
    )
    if result.status != "UNRESOLVED":
        return result
    device = scope_device_identity(zone.scope)
    if not device:
        return PANReferenceResolution(
            "SOURCE_ONLY",
            zone.name,
            "zone_protection_profile",
            name,
            "zone-protection-profile",
            zone.scope,
            resolution_reason="profile ownership requires explicit device context",
            owner_family="zone",
            owner_source_path=zone.source_path,
            owner_identity=source_identity(zone),
            classification="unscoped",
        )
    candidates = tuple(
        item
        for item in index.device_candidates("zone-protection-profile", name, device)
        if item.scope is not None and item.scope.kind == "device"
    )
    if len(candidates) == 1:
        target = candidates[0]
        return PANReferenceResolution(
            "RESOLVED",
            zone.name,
            "zone_protection_profile",
            name,
            "zone-protection-profile",
            zone.scope,
            target.scope,
            target.source_path,
            "one profile on the same explicit device",
            "zone",
            zone.source_path,
            source_identity(zone),
            classification="configured-object",
        )
    if len(candidates) > 1:
        return PANReferenceResolution(
            "AMBIGUOUS",
            zone.name,
            "zone_protection_profile",
            name,
            "zone-protection-profile",
            zone.scope,
            resolution_reason="multiple same-device profile candidates",
            owner_family="zone",
            owner_source_path=zone.source_path,
            owner_identity=source_identity(zone),
            classification="ambiguous",
        )
    return result


def append_profile_setting_references(
    result: list[PANReferenceResolution],
    index: ReferenceIndex,
    owner,
    owner_family: str,
) -> None:
    profile_setting = getattr(owner, "profile_setting", None)
    if profile_setting is None:
        return
    present_families = index.present_families
    for name in profile_setting.groups or ():
        result.append(
            resolve_reference(
                index, owner, "profile_setting.groups", name, ("security-profile-group",), owner_family=owner_family
            )
        )
    for profile_type, names in (profile_setting.profiles or {}).items():
        family, default_source_only = PROFILE_FAMILIES.get(profile_type, (f"{profile_type}-profile", True))
        source_only = default_source_only and family not in present_families
        for name in names or ():
            result.append(
                resolve_reference(
                    index,
                    owner,
                    f"profile_setting.profiles.{profile_type}",
                    name,
                    (family,),
                    owner_family=owner_family,
                    source_only=source_only,
                )
            )


def append_user_reference(
    result: list[PANReferenceResolution],
    index: ReferenceIndex,
    owner,
    field: str,
    name: str,
    owner_family: str,
) -> None:
    families = ("local-user", "local-user-group", "dynamic-user-group")
    has_match = any(index.candidates(family, name, owner.scope) for family in families)
    result.append(
        resolve_reference(index, owner, field, name, families, owner_family=owner_family, source_only=not has_match)
    )


def append_network_address_reference(
    result: list[PANReferenceResolution],
    index: ReferenceIndex,
    owner,
    field: str,
    name: str | None,
    owner_family: str,
) -> None:
    if not name or is_address_literal(name):
        return
    direct = index.candidates("address", name, owner.scope)
    device = scope_device_identity(owner.scope)
    same_device = index.device_candidates("address", name, device)
    seen: dict[int, object] = {}
    for item in (*direct, *same_device):
        seen.setdefault(id(item), item)
    candidates = tuple(seen.values())
    if not candidates:
        return
    # Candidate existence does not prove effective network ownership or compatible address use.
    result.append(
        PANReferenceResolution(
            "AMBIGUOUS" if len(candidates) > 1 else "SOURCE_ONLY",
            owner.name,
            field,
            name,
            "address",
            owner.scope,
            resolution_reason="address type, value and effective VSYS/template visibility require review",
            owner_family=owner_family,
            owner_source_path=owner.source_path,
            owner_identity=source_identity(owner),
            classification="ambiguous" if len(candidates) > 1 else "source-only-object",
            reason_code="NETWORK_ADDRESS_REVIEW",
        )
    )


def detect_shadowing(index: ReferenceIndex) -> tuple[PANShadowedObject, ...]:
    """Identify objects with multiple visible candidates from their own scope."""
    unique: dict[tuple[str, str, str], PANShadowedObject] = {}
    for obj in index.objects:
        candidates = index.candidates(obj.family, obj.name, obj.scope)
        if len(candidates) > 1:
            visible_from = pan_scope_identity(obj.scope)
            unique[(obj.family, obj.name, visible_from)] = PANShadowedObject(
                obj.family,
                obj.name,
                visible_from,
                candidates,
                "ambiguous unless effective precedence is explicitly extracted",
            )
    return tuple(unique.values())


__all__ = [
    "append_network_address_reference",
    "append_profile_setting_references",
    "append_user_reference",
    "detect_shadowing",
    "resolve_interface_reference",
    "resolve_reference",
    "resolve_zone_protection_reference",
]
