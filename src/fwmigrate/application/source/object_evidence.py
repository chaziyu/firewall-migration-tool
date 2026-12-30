"""Adapt existing scoped vendor resolutions for the address usage graph."""

from collections import defaultdict
from fwmigrate.vendors.fortigate.model.common.scope import source_scope
from fwmigrate.vendors.fortigate.transform.address_families import ipv4_vips
from fwmigrate.vendors.fortigate.relationships.references.scope import owned_vdom

from fwmigrate.analysis.objects.usage_index import UsageIndex
from fwmigrate.source_reporting.object_relationships import (
    address_object_id,
    fortigate_address_references,
    pan_scope_key,
    source_identity_key,
    fortigate_identity,
    fortigate_owner_id,
    pan_reference_owner_id,
)


def fortigate_edges(config, index):
    from fwmigrate.vendors.fortigate.relationships.references import ReferenceKind as Kind

    edges = []
    fortigate_address_references(config, index, evidence=edges)
    for section, items, fields in (
        ("central_snat", config.nat.central_snat_rules, ("orig_addr", "dst_addr", "orig_addr6", "dst_addr6")),
        ("proxy_policies", config.firewall.proxy_policies, ("srcaddr", "dstaddr", "srcaddr6", "dstaddr6")),
        ("routes", config.routing.static_routes, ("dstaddr",)),
        ("vips", ipv4_vips(config), ("mapped_addr", "extaddr")),
    ):
        for i, rule in enumerate(items):
            label = (
                getattr(rule, "name", None) or getattr(rule, "policy_id", None) or getattr(rule, "seq_num", None)
            )
            for field in fields:
                v6 = field.endswith("6") or getattr(rule, "address_family", "") == "ipv6"
                kinds = (Kind.ADDRESS6, Kind.ADDRESS_GROUP6) if v6 else (Kind.ADDRESS, Kind.ADDRESS_GROUP)
                values = getattr(rule, field)
                for name in [values] if isinstance(values, str) else values or ():
                    scope = owned_vdom(rule)
                    hit = index.resolve_any(vdom=scope, name=name, kinds=kinds)
                    status = "unresolved"
                    target = None
                    if hit:
                        ambiguous = index.has_duplicate(
                            hit.kind,
                            scope=source_scope("vdom", scope),
                            name=name,
                        )
                        if section == "proxy_policies" and not v6:
                            ambiguous |= index.get(Kind.PROXY_ADDRESS, vdom=scope, name=name) is not None
                        status = "ambiguous" if ambiguous else "resolved"
                        if hit.target is not None and not hit.predefined and status == "resolved":
                            path = "firewall address" if hit.kind == kinds[0] else "firewall addrgrp"
                            target = fortigate_identity(hit.target, path + ("6" if v6 else ""))
                    edges.append(
                        dict(
                            source_object_id=fortigate_owner_id(section, rule, i),
                            source_name=str(label),
                            source_section=section,
                            scope_id=owned_vdom(rule),
                            target_object_id=target,
                            configured_name=name,
                            reference_field=field,
                            resolution_status=status,
                            reference_type=section,
                        )
                    )
    # resolve_any follows vendor lookup order. Do not treat an inferred
    # winner as confirmed when both an address and group have the same name.
    conflicts = {(owned_vdom(item), item.name, item.address_family) for item in config.objects.addresses}
    conflicts.intersection_update(
        (owned_vdom(item), item.name, item.address_family) for item in config.objects.address_groups
    )
    if conflicts:
        for edge in edges:
            family = (
                "ipv6"
                if (edge.get("reference_field") or "").endswith("6")
                or edge.get("source_path") == "firewall addrgrp6"
                else "ipv4"
            )
            if (edge.get("scope_id"), edge["configured_name"], family) in conflicts:
                edge.update(
                    resolution_status="ambiguous",
                    target_object_id=None,
                    resolution_reason="Address and group share a name in this scope",
                )
    return edges


def pan_edges(config, resolutions):
    targets = defaultdict(list)
    for item in (*config.addresses, *config.address_groups):
        targets[item.source_path, pan_scope_key(item.scope), item.name].append(
            address_object_id(("palo_alto", *source_identity_key(item)))
        )
    sections = {"policy": "policies", "nat": "nat", "address-group": "address_groups"}
    for ref in resolutions:
        if "address" not in ref.expected_family or ref.resolution_reason in {
            "PAN-OS special value",
            "PAN-OS address literal",
        }:
            continue
        candidates = targets.get(
            (ref.target_source_path, pan_scope_key(ref.resolved_target_scope), ref.reference_name), ()
        )
        status = "ambiguous" if len(candidates) > 1 else ref.status.lower()
        if not candidates and status == "resolved":
            status = "unresolved"
        yield dict(
            source_object_id=pan_reference_owner_id(ref),
            source_name=ref.owner_name,
            source_section=sections.get(ref.owner_family),
            scope_id=pan_scope_key(ref.source_scope),
            configured_name=ref.reference_name,
            reference_field=ref.owner_field,
            reference_type=ref.owner_family,
            resolution_status=status,
            resolution_reason=ref.resolution_reason,
            target_object_id=candidates[0] if len(candidates) == 1 and status == "resolved" else None,
        )


def address_rows(entry):
    """Project only the fields needed for analysis, using inventory identities and semantics."""
    if entry.source_vendor == "checkpoint":
        from fwmigrate.vendors.checkpoint.object_evidence import address_rows as checkpoint_rows

        yield from checkpoint_rows(entry.analysis.config)
    elif entry.source_vendor == "fortigate":
        from fwmigrate.vendors.fortigate.address_semantics import classify_address

        extracted = entry.analysis.extracted
        occurrences = defaultdict(int)
        for item in extracted.config.objects.addresses:
            section = "firewall address6" if item.address_family == "ipv6" else "firewall address"
            key = (item.vdom, section, item.name)
            semantics = classify_address(item, fortios_version=extracted.source_metadata.fortios_version)
            yield dict(
                object_id=fortigate_identity(item, section, occurrences[key]),
                name=item.name,
                scope_id=item.vdom,
                source_section=section,
                address_kind=semantics.address_kind.value,
                normalized_value=semantics.normalized_value,
                value=semantics.source_value,
                associated_interface=item.associated_interface,
            )
            occurrences[key] += 1
    else:
        from fwmigrate.vendors.palo_alto.address_semantics import classify_address
        from fwmigrate.vendors.palo_alto.relationships.address_interfaces import address_interface_associations

        config = entry.analysis.config
        interfaces = address_interface_associations(config)
        for item in config.addresses:
            identity = source_identity_key(item)
            semantics = classify_address(item)
            yield dict(
                object_id=address_object_id(("palo_alto", *identity)),
                name=item.name,
                scope_id=pan_scope_key(item.scope),
                source_section="address",
                address_kind=semantics.address_kind.value,
                normalized_value=semantics.normalized_value,
                value=semantics.source_value,
                associated_interface=", ".join(interfaces.get(identity[:4], ())) or None,
            )


def build_usage(entry):
    analysis = entry.analysis
    if entry.source_vendor == "checkpoint":
        from fwmigrate.vendors.checkpoint.object_evidence import reference_edges

        edges = reference_edges(analysis.config, analysis.derived.references, analysis.derived.policy_traversal)
        # Unsupported reference families and partial collections prevent a definitive unused claim.
        complete = False
    elif entry.source_vendor == "fortigate":
        config = analysis.extracted.config
        edges = fortigate_edges(config, analysis.derived.references)
        complete = bool(config.firewall.firewall_policies or config.nat.central_snat_rules)
    else:
        config = analysis.config
        edges = pan_edges(config, analysis.derived.reference_resolutions)
        complete = (
            bool(config.security_rules or config.nat_rules)
            and not config.extraction_issues
            and not any(g.dynamic_filter for g in config.address_groups)
        )
    return UsageIndex(edges, complete and entry.collection_status in (None, "SUCCESS"))
