"""Reporting projections over existing vendor reference resolvers."""

from pydantic import BaseModel
from fwmigrate.vendors.fortigate.model.common.scope import source_scope

from .address_presentation import address_object_id
from fwmigrate.vendors.fortigate.relationships.references.scope import owned_vdom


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


def fortigate_identity(item, section: str, occurrence: int = 0) -> str:
    return address_object_id(("fortigate", owned_vdom(item), section, item.address_family, item.name, occurrence))


def fortigate_owner_id(section, item, index):
    return address_object_id(("fortigate", owned_vdom(item), section, index))


def fortigate_group_references(config, index) -> dict[tuple[str | None, str, str], list[dict]]:
    """Project VDOM-aware group edges using FortiGate's existing ReferenceIndex."""
    from fwmigrate.vendors.fortigate.relationships.references import ReferenceKind

    output: dict[tuple[str | None, str, str], list[dict]] = {}
    for group in config.objects.address_groups:
        source_section = "firewall addrgrp6" if group.address_family == "ipv6" else "firewall addrgrp"
        source_id = fortigate_identity(group, source_section)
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
                resolved = index.resolve_any(vdom=owned_vdom(group), name=name, kinds=kinds)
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
                        target_id = fortigate_identity(target, source_path)
                    else:
                        reason = "reference resolved to a source object outside the address inventory"
                    duplicates = index.has_duplicate(
                        resolved.kind,
                        scope=source_scope("vdom", owned_vdom(group)),
                        name=name,
                    )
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


def fortigate_address_references(config, index, *, evidence=None) -> dict[str, list[dict]]:
    """Project direct policy address references using the existing VDOM index."""
    from fwmigrate.vendors.fortigate.relationships.references import ReferenceKind

    occurrences: dict[tuple[str | None, str, str], int] = {}
    target_ids: dict[int, str] = {}
    for item in config.objects.addresses:
        section = "firewall address6" if item.address_family == "ipv6" else "firewall address"
        key = (item.vdom, section, item.name)
        occurrence = occurrences.get(key, 0)
        occurrences[key] = occurrence + 1
        target_ids[id(item)] = fortigate_identity(item, section, occurrence)

    output: dict[str, list[dict]] = {}
    if evidence is not None:
        for group in config.objects.address_groups:
            section = "firewall addrgrp6" if group.address_family == "ipv6" else "firewall addrgrp"
            target_ids[id(group)] = fortigate_identity(group, section)
    for policy in config.firewall.firewall_policies:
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
                resolved = index.resolve_any(vdom=owned_vdom(policy), name=name, kinds=kinds)
                target = resolved.target if resolved is not None else None
                is_address = target is not None and id(target) in target_ids
                duplicates = bool(resolved and index.has_duplicate(
                    resolved.kind,
                    scope=source_scope("vdom", owned_vdom(policy)),
                    name=name,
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
                if evidence is not None:
                    evidence.append(dict(edge, source_name=policy.name or str(policy.policy_id), scope_id=owned_vdom(policy)))
                if target_id:
                    output.setdefault(target_id, []).append(edge)
    group_edges = fortigate_group_references(config, index)
    for (scope, group_name, _family), edges in group_edges.items():
        for edge in edges:
            if evidence is not None:
                evidence.append(dict(edge, source_section="address_groups", source_name=group_name, scope_id=scope))
            target_id = edge.get("target_object_id")
            if target_id and edge.get("reference_type") == "group_membership":
                edge["source_section"] = "address_groups"
                output.setdefault(target_id, []).append(edge)
    return output


def pan_reference_owner_id(resolution) -> str:
    identity = tuple(resolution.owner_identity)
    if resolution.owner_family != "address-group":
        identity = (resolution.owner_family, *identity)
    return address_object_id(("palo_alto", *identity))


def palo_alto_address_references(config, resolutions) -> dict[str, list[dict]]:
    """Project direct policy and NAT address edges from existing scoped resolutions."""
    address_ids = {id(item) for item in config.objects.addresses}
    group_ids = {id(item) for item in config.objects.address_groups}
    targets: dict[tuple[str, str, str], list] = {}
    objects = (*config.objects.addresses, *config.objects.address_groups)
    for item in objects:
        targets.setdefault((item.source_path, pan_scope_key(item.scope), item.name), []).append(item)
    output: dict[str, list[dict]] = {}
    owner_sections = {"policy": "policies", "nat": "nat", "address-group": "address_groups"}
    for resolution in resolutions:
        if resolution.owner_family not in owner_sections or not resolution.target_source_path:
            continue
        candidates = targets.get((resolution.target_source_path, pan_scope_key(resolution.resolved_target_scope), resolution.reference_name), ())
        if len(candidates) != 1:
            continue
        target = candidates[0]
        if id(target) in group_ids or id(target) not in address_ids:
            continue
        target_id = address_object_id(("palo_alto", *source_identity_key(target)))
        owner_id = pan_reference_owner_id(resolution)
        field = resolution.owner_field or ""
        edge = ObjectReference(
            source_object_id=owner_id,
            target_object_id=target_id,
            source_section=owner_sections[resolution.owner_family],
            target_section="addresses",
            reference_type=("policy_source" if field == "source" else "policy_destination")
            if resolution.owner_family == "policy" else "group_membership" if resolution.owner_family == "address-group" else "nat_reference",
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
    groups = {source_identity_key(group): group for group in config.objects.address_groups}
    group_ids = {id(group) for group in config.objects.address_groups}
    targets_by_key: dict[tuple[str, str, str], list] = {}
    objects = (*config.objects.addresses, *config.objects.address_groups)
    for item in objects:
        targets_by_key.setdefault((item.source_path, pan_scope_key(item.scope), item.name), []).append(item)
    for resolution in resolutions:
        if resolution.owner_family != "address-group" or resolution.owner_field != "static_members":
            continue
        owner = groups.get(tuple(resolution.owner_identity))
        if owner is None:
            continue
        owner_id = address_object_id(("palo_alto", *tuple(resolution.owner_identity)))
        candidates = (targets_by_key.get((resolution.target_source_path, pan_scope_key(resolution.resolved_target_scope), resolution.reference_name), ())
                     if resolution.target_source_path else ())
        target = candidates[0] if len(candidates) == 1 else None
        target_id = None
        target_section = None
        if target is not None:
            target_id = address_object_id(("palo_alto", *source_identity_key(target)))
            target_section = "address_groups" if id(target) in group_ids else "addresses"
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
    from fwmigrate.vendors.palo_alto.identity import source_identity

    return source_identity(item)


def pan_scope_key(scope) -> str:
    from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity

    return pan_scope_identity(scope) if scope else "<unscoped>"


def _asa_identity(section: str, scope: str | None, name: str | None, occurrence: int = 0) -> str:
    return address_object_id(("cisco_asa", scope, section, name or "", occurrence))


def _asa_target_registry(config) -> dict[int, tuple[str, str]]:
    """Map object Python id() -> (target_section, target_object_id) for ASA objects."""
    registry: dict[int, tuple[str, str]] = {}
    collections = (
        ("addresses", "network_objects", getattr(config, "network_objects", ()) or ()),
        ("address_groups", "network_groups", getattr(config, "network_groups", ()) or ()),
        ("services", "service_objects", getattr(config, "service_objects", ()) or ()),
        ("service_groups", "service_groups", getattr(config, "service_groups", ()) or ()),
        ("name_aliases", "name_aliases", getattr(config, "name_aliases", ()) or ()),
    )
    for section, id_section, items in collections:
        occurrences: dict[tuple[str | None, str], int] = {}
        for item in items:
            ctx = getattr(item, "source_context", None)
            name = getattr(item, "name", None) or ""
            occ = occurrences.get((ctx, name), 0)
            occurrences[(ctx, name)] = occ + 1
            registry[id(item)] = (section, _asa_identity(id_section, ctx, name, occ))
    return registry


def cisco_asa_group_references(config, index) -> dict[tuple[str | None, str], list[dict]]:
    """Project context-aware Cisco ASA network-group membership edges."""
    from fwmigrate.vendors.cisco_asa.relationships.references import ASAReferenceKind, ASAReferenceStatus

    targets = _asa_target_registry(config)
    output: dict[tuple[str | None, str], list[dict]] = {}
    kind_map = {
        "network_object": ASAReferenceKind.NETWORK_OBJECT,
        "network_group": ASAReferenceKind.NETWORK_GROUP,
        "nested_group": ASAReferenceKind.NETWORK_GROUP,
        "name_alias": ASAReferenceKind.NAME_ALIAS,
    }
    for group in getattr(config, "network_groups", ()) or ():
        ctx = getattr(group, "source_context", None)
        owner_id = targets.get(id(group), ("address_groups", _asa_identity("network_groups", ctx, group.name)))[1]
        edges: list[dict] = []
        for entry in getattr(group, "member_entries", ()) or ():
            entry_type = entry.get("type") if isinstance(entry, dict) else getattr(entry, "type", None)
            value = entry.get("value") if isinstance(entry, dict) else getattr(entry, "value", None)
            kind = kind_map.get(entry_type or "")
            if kind is None or not value:
                continue
            resolved = index.resolve(ctx, kind, str(value))
            target_info = targets.get(id(resolved.target)) if resolved.target is not None else None
            target_section, target_id = target_info if target_info else (None, None)
            edges.append(ObjectReference(
                source_object_id=owner_id,
                target_object_id=target_id if resolved.status is ASAReferenceStatus.RESOLVED else None,
                source_section="address_groups",
                target_section=target_section if resolved.status is ASAReferenceStatus.RESOLVED else None,
                reference_type="group_membership",
                reference_field="members",
                configured_name=str(value),
                resolution_status=resolved.status.value.lower(),
                resolution_reason=(
                    "duplicate definitions in the same context"
                    if resolved.status is ASAReferenceStatus.AMBIGUOUS
                    else None
                ),
            ).model_dump(mode="json"))
        output[(ctx, group.name)] = edges
    return output


def cisco_asa_address_references(config, index) -> dict[str, list[dict]]:
    """Index incoming references onto ASA network/service objects, groups, and name aliases."""
    from fwmigrate.vendors.cisco_asa.relationships.references import ASAReferenceKind, ASAReferenceStatus

    targets = _asa_target_registry(config)
    output: dict[str, list[dict]] = {}

    def record(
        *,
        ctx: str | None,
        owner_id: str,
        source_section: str,
        reference_type: str,
        reference_field: str,
        name: str | None,
        kinds: tuple[ASAReferenceKind, ...],
    ) -> None:
        if not name:
            return
        resolved = (
            index.resolve(ctx, kinds[0], name)
            if len(kinds) == 1
            else index.resolve_one_of(ctx, name, kinds)
        )
        if resolved.target is None or resolved.status is not ASAReferenceStatus.RESOLVED:
            return
        target_info = targets.get(id(resolved.target))
        if target_info is None:
            return
        target_section, target_id = target_info
        output.setdefault(target_id, []).append(ObjectReference(
            source_object_id=owner_id,
            target_object_id=target_id,
            source_section=source_section,
            target_section=target_section,
            reference_type=reference_type,
            reference_field=reference_field,
            configured_name=name,
            resolution_status="resolved",
        ).model_dump(mode="json"))

    net_kinds = (ASAReferenceKind.NETWORK_OBJECT, ASAReferenceKind.NETWORK_GROUP, ASAReferenceKind.NAME_ALIAS)
    svc_kinds = (ASAReferenceKind.SERVICE_OBJECT, ASAReferenceKind.SERVICE_GROUP)

    for rule in getattr(config, "access_rules", ()) or ():
        ctx = getattr(rule, "source_context", None)
        owner_id = _asa_identity("acl_rules", ctx, str(getattr(rule, "source_order", 0)))
        for field, endpoint, ref_type in (
            ("source", getattr(rule, "source_endpoint", None), "policy_source"),
            ("destination", getattr(rule, "destination_endpoint", None), "policy_destination"),
        ):
            if endpoint and getattr(endpoint, "type", None) in {"object", "object-group", "network_object", "network_group", "name_alias"}:
                record(ctx=ctx, owner_id=owner_id, source_section="policies",
                       reference_type=ref_type, reference_field=field,
                       name=getattr(endpoint, "value", None), kinds=net_kinds)
        for field, svc_name in (("service", getattr(rule, "service", None)),
                                ("protocol_object", getattr(rule, "protocol_object", None))):
            if svc_name:
                record(ctx=ctx, owner_id=owner_id, source_section="policies",
                       reference_type="policy_service", reference_field=field,
                       name=svc_name, kinds=svc_kinds)
        for field, port_spec in (("source_port", getattr(rule, "source_port", None)),
                                 ("destination_port", getattr(rule, "destination_port", None))):
            if port_spec and getattr(port_spec, "type", None) in {"object", "object_group"}:
                for val in getattr(port_spec, "values", ()) or ():
                    record(ctx=ctx, owner_id=owner_id, source_section="policies",
                           reference_type="policy_service", reference_field=field,
                           name=val, kinds=svc_kinds)

    for nat in getattr(config, "nat_rules", ()) or ():
        ctx = getattr(nat, "source_context", None)
        owner_id = _asa_identity("nat_rules", ctx, str(getattr(nat, "source_order", 0)))
        for field in ("real_source", "mapped_source", "real_destination", "mapped_destination", "pat_pool"):
            record(ctx=ctx, owner_id=owner_id, source_section="nat",
                   reference_type="nat_reference", reference_field=field,
                   name=getattr(nat, field, None), kinds=net_kinds)
        for field in ("real_service", "mapped_service"):
            record(ctx=ctx, owner_id=owner_id, source_section="nat",
                   reference_type="nat_service", reference_field=field,
                   name=getattr(nat, field, None), kinds=svc_kinds)

    for edges in cisco_asa_group_references(config, index).values():
        for edge in edges:
            target_id = edge.get("target_object_id")
            if target_id:
                output.setdefault(target_id, []).append(edge)

    for sgrp in getattr(config, "service_groups", ()) or ():
        ctx = getattr(sgrp, "source_context", None)
        owner_id = targets.get(id(sgrp), ("service_groups", _asa_identity("service_groups", ctx, sgrp.name)))[1]
        for entry in getattr(sgrp, "member_entries", ()) or ():
            entry_type = entry.get("type") if isinstance(entry, dict) else getattr(entry, "type", None)
            value = entry.get("value") if isinstance(entry, dict) else getattr(entry, "value", None)
            if entry_type in {"service_object", "service_group"} and value:
                kind = ASAReferenceKind.SERVICE_OBJECT if entry_type == "service_object" else ASAReferenceKind.SERVICE_GROUP
                record(ctx=ctx, owner_id=owner_id, source_section="service_groups",
                       reference_type="group_membership", reference_field="members",
                       name=str(value), kinds=(kind,))

    for cmap in getattr(config, "crypto_maps", ()) or ():
        ctx = getattr(cmap, "source_context", None)
        owner_id = _asa_identity("crypto_maps", ctx, cmap.name or cmap.map_name)
        for peer in (getattr(cmap, "peers", None) or ([cmap.peer] if cmap.peer else ())):
            record(ctx=ctx, owner_id=owner_id, source_section="vpn_tunnels",
                   reference_type="vpn_peer", reference_field="peer",
                   name=peer, kinds=(ASAReferenceKind.NAME_ALIAS,))

    for tg in getattr(config, "tunnel_groups", ()) or ():
        ctx = getattr(tg, "source_context", None)
        owner_id = _asa_identity("tunnel_groups", ctx, tg.name)
        record(ctx=ctx, owner_id=owner_id, source_section="vpn_tunnels",
               reference_type="vpn_peer", reference_field="peer_address",
               name=getattr(tg, "peer_address", None), kinds=(ASAReferenceKind.NAME_ALIAS,))

    for route in getattr(config, "static_routes", ()) or ():
        ctx = getattr(route, "source_context", None)
        owner_id = _asa_identity("static_routes", ctx, getattr(route, "name", None) or getattr(route, "destination", ""))
        for field in ("destination", "gateway"):
            record(ctx=ctx, owner_id=owner_id, source_section="routes",
                   reference_type="route_reference", reference_field=field,
                   name=getattr(route, field, None), kinds=(ASAReferenceKind.NAME_ALIAS,))

    return output
