"""Reporting projections over existing vendor reference resolvers."""

from pydantic import BaseModel

from .address_presentation import address_object_id


class ObjectReference(BaseModel):
    source_object_id: str
    target_object_id: str | None = None
    source_section: str | None = None
    target_section: str | None = None
    reference_type: str
    reference_field: str | None = None
    configured_name: str
    resolution_status: str
    resolution_reason: str | None = None
    source_path: str | None = None


def _fortigate_identity(item, section: str, occurrence: int = 0) -> str:
    return address_object_id(("fortigate", item.vdom, section, item.address_family, item.name, occurrence))


def fortigate_group_references(config, index) -> dict[tuple[str | None, str, str], list[dict]]:
    """Project VDOM-aware group edges using FortiGate's existing ReferenceIndex."""
    from ..vendors.fortigate.relationships.references import ReferenceKind

    output: dict[tuple[str | None, str, str], list[dict]] = {}
    for group in config.address_groups:
        source_section = "firewall addrgrp6" if group.address_family == "ipv6" else "firewall addrgrp"
        source_id = _fortigate_identity(group, source_section)
        output[(group.vdom, group.name, group.address_family)] = []
        address_kind = ReferenceKind.ADDRESS6 if group.address_family == "ipv6" else ReferenceKind.ADDRESS
        group_kind = ReferenceKind.ADDRESS_GROUP6 if group.address_family == "ipv6" else ReferenceKind.ADDRESS_GROUP
        kinds = (address_kind, group_kind) if group.address_family == "ipv6" else (
            address_kind, group_kind, ReferenceKind.WILDCARD_FQDN, ReferenceKind.EXTERNAL_ADDRESS,
        )
        for field, members, exclusion in (
            ("members", group.members or (), False),
            ("exclude_members", group.exclude_members or (), True),
        ):
            for name in members:
                resolved = index.resolve_any(vdom=group.vdom or "root", name=name, kinds=kinds)
                status = "resolved" if resolved is not None else "unresolved"
                target_id = None
                target_section = None
                reason = None
                if resolved is not None and not resolved.predefined and resolved.target is not None:
                    target = resolved.target
                    target_is_group = resolved.kind in {ReferenceKind.ADDRESS_GROUP, ReferenceKind.ADDRESS_GROUP6}
                    if resolved.kind in {ReferenceKind.ADDRESS, ReferenceKind.ADDRESS6, ReferenceKind.ADDRESS_GROUP, ReferenceKind.ADDRESS_GROUP6}:
                        source_path = ("firewall addrgrp6" if target.address_family == "ipv6" else "firewall addrgrp") if target_is_group else ("firewall address6" if target.address_family == "ipv6" else "firewall address")
                        target_section = "address_groups" if target_is_group else "addresses"
                        target_id = _fortigate_identity(target, source_path)
                    else:
                        reason = "reference resolved to a source object outside the address inventory"
                    duplicates = any(duplicate.kind == resolved.kind and duplicate.vdom == (group.vdom or "root") and duplicate.name == name for duplicate in index.duplicates)
                    if duplicates:
                        status = "ambiguous"
                        target_id = None
                        reason = "duplicate definitions in the same VDOM"
                elif resolved is not None and resolved.predefined:
                    reason = "recognized vendor object has no source definition in this backup"
                output[(group.vdom, group.name, group.address_family)].append(ObjectReference(
                    source_object_id=source_id,
                    target_object_id=target_id,
                    target_section=target_section,
                    reference_type="group_exclusion" if exclusion else "group_membership",
                    reference_field=field,
                    configured_name=name,
                    resolution_status=status,
                    resolution_reason=reason,
                    source_path=source_section,
                ).model_dump(mode="json"))
    return output


def fortigate_address_references(config, index) -> dict[str, list[dict]]:
    """Project direct policy address references using the existing VDOM index."""
    from ..vendors.fortigate.relationships.references import ReferenceKind

    occurrences: dict[tuple[str | None, str, str], int] = {}
    target_ids: dict[int, str] = {}
    for item in config.addresses:
        section = "firewall address6" if item.address_family == "ipv6" else "firewall address"
        key = (item.vdom, section, item.name)
        occurrence = occurrences.get(key, 0)
        occurrences[key] = occurrence + 1
        target_ids[id(item)] = _fortigate_identity(item, section, occurrence)

    output: dict[str, list[dict]] = {}
    for policy in config.policies:
        owner_id = address_object_id(("fortigate", policy.vdom, "firewall policy", policy.policy_id, 0))
        for field, names, family in (
            ("srcaddr", policy.srcaddr or (), "ipv4"),
            ("dstaddr", policy.dstaddr or (), "ipv4"),
            ("srcaddr6", policy.srcaddr6 or (), "ipv6"),
            ("dstaddr6", policy.dstaddr6 or (), "ipv6"),
        ):
            address_kind = ReferenceKind.ADDRESS6 if family == "ipv6" else ReferenceKind.ADDRESS
            group_kind = ReferenceKind.ADDRESS_GROUP6 if family == "ipv6" else ReferenceKind.ADDRESS_GROUP
            kinds = (address_kind, group_kind) if family == "ipv6" else (
                address_kind, group_kind, ReferenceKind.WILDCARD_FQDN, ReferenceKind.EXTERNAL_ADDRESS,
            )
            for name in names:
                resolved = index.resolve_any(vdom=policy.vdom or "root", name=name, kinds=kinds)
                target = resolved.target if resolved is not None else None
                is_address = target is not None and id(target) in target_ids
                duplicates = bool(resolved and any(
                    duplicate.kind == resolved.kind and duplicate.vdom == (policy.vdom or "root")
                    and duplicate.name == name for duplicate in index.duplicates
                ))
                target_id = target_ids.get(id(target)) if is_address and not duplicates else None
                status = "ambiguous" if duplicates else "resolved" if resolved else "unresolved"
                edge = ObjectReference(
                    source_object_id=owner_id,
                    target_object_id=target_id,
                    source_section="policies",
                    target_section="addresses" if target_id else None,
                    reference_type="policy_source" if field.startswith("src") else "policy_destination",
                    reference_field=field,
                    configured_name=name,
                    resolution_status=status,
                    resolution_reason="duplicate definitions in the same VDOM" if duplicates else None,
                ).model_dump(mode="json")
                if target_id:
                    output.setdefault(target_id, []).append(edge)
    group_edges = fortigate_group_references(config, index)
    for edges in group_edges.values():
        for edge in edges:
            target_id = edge.get("target_object_id")
            if target_id and edge.get("reference_type") == "group_membership":
                edge["source_section"] = "address_groups"
                output.setdefault(target_id, []).append(edge)
    return output


def palo_alto_address_references(config, resolutions) -> dict[str, list[dict]]:
    """Project direct policy and NAT address edges from existing scoped resolutions."""
    objects = (*config.addresses, *config.address_groups)
    targets = {
        (item.source_path, pan_scope_key(item.scope), item.name): item
        for item in objects
    }
    output: dict[str, list[dict]] = {}
    owner_sections = {"policy": "policies", "nat": "nat_rules", "address-group": "address_groups"}
    for resolution in resolutions:
        if resolution.owner_family not in owner_sections or not resolution.target_source_path:
            continue
        target = targets.get((resolution.target_source_path, pan_scope_key(resolution.resolved_target_scope), resolution.reference_name))
        if target is None:
            continue
        target_is_group = target in config.address_groups
        if target_is_group:
            continue
        target_id = address_object_id(("palo_alto", *source_identity_key(target)))
        owner_id = address_object_id(("palo_alto", resolution.owner_family, *tuple(resolution.owner_identity)))
        field = resolution.owner_field or ""
        edge = ObjectReference(
            source_object_id=owner_id,
            target_object_id=target_id,
            source_section=owner_sections[resolution.owner_family],
            target_section="addresses",
            reference_type=("policy_source" if field == "source" else "policy_destination")
            if resolution.owner_family == "policy" else "nat_reference",
            reference_field=field,
            configured_name=resolution.reference_name,
            resolution_status=resolution.status.lower(),
            resolution_reason=resolution.resolution_reason or None,
            source_path=resolution.owner_source_path,
        ).model_dump(mode="json")
        output.setdefault(target_id, []).append(edge)
    return output


def palo_alto_group_references(config, resolutions) -> dict[tuple[str, str], list[dict]]:
    """Project PAN-OS group edges from its scope-aware reference resolution output."""
    by_group: dict[tuple[str, str], list[dict]] = {}
    groups = {source_identity_key(group): group for group in config.address_groups}
    for resolution in resolutions:
        if resolution.owner_family != "address-group" or resolution.owner_field != "static_members":
            continue
        owner = groups.get(tuple(resolution.owner_identity))
        if owner is None:
            continue
        owner_id = address_object_id(("palo_alto", *tuple(resolution.owner_identity)))
        target = None
        if resolution.target_source_path:
            target = next((item for item in (*config.addresses, *config.address_groups)
                           if item.source_path == resolution.target_source_path
                           and item.scope == resolution.resolved_target_scope
                           and item.name == resolution.reference_name), None)
        target_id = None
        target_section = None
        if target is not None:
            target_id = address_object_id(("palo_alto", *source_identity_key(target)))
            target_section = "address_groups" if target in config.address_groups else "addresses"
        key = (pan_scope_key(owner.scope), owner.name or "")
        by_group.setdefault(key, []).append(ObjectReference(
            source_object_id=owner_id,
            target_object_id=target_id,
            target_section=target_section,
            reference_type="group_membership",
            reference_field=resolution.owner_field,
            configured_name=resolution.reference_name,
            resolution_status=resolution.status.lower(),
            resolution_reason=resolution.resolution_reason or None,
            source_path=resolution.owner_source_path,
        ).model_dump(mode="json"))
    return by_group


def source_identity_key(item) -> tuple:
    from ..vendors.palo_alto.identity import source_identity

    return source_identity(item)


def pan_scope_key(scope) -> str:
    from ..vendors.palo_alto.source_model import pan_scope_identity

    return pan_scope_identity(scope) if scope else "<unscoped>"
