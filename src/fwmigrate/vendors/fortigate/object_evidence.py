"""FortiGate object evidence rows and scoped address reference edges."""

from __future__ import annotations

from collections import defaultdict

from fwmigrate.source_reporting.object_relationships import (
    fortigate_address_references,
    fortigate_identity,
    fortigate_owner_id,
)

from .address_semantics import classify_address
from .model.common.scope import source_scope
from .relationships.references import ReferenceKind as Kind
from .relationships.references.scope import owned_vdom
from .transform.address_families import ipv4_vips


def fortigate_edges(config, index):
    """Build address reference evidence edges from existing scoped FortiGate resolutions."""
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


def address_rows(extracted):
    """Project only the fields needed for analysis, using inventory identities and semantics."""
    occurrences = defaultdict(int)
    version = extracted.source_metadata.fortios_version
    for item in extracted.config.objects.addresses:
        section = "firewall address6" if item.address_family == "ipv6" else "firewall address"
        key = (item.vdom, section, item.name)
        semantics = classify_address(item, fortios_version=version)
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


__all__ = ["address_rows", "fortigate_edges"]
