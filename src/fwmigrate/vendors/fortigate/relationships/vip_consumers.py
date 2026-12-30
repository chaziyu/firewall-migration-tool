"""Scoped, configuration-only VIP consumers for reporting."""

from collections import defaultdict

from fwmigrate.vendors.fortigate.transform.address_families import (
    ipv4_vip_groups,
    ipv4_vips,
    ipv6_vip_groups,
    ipv6_vips,
)

from .dependencies import RelationshipContext, build_relationship_context
from .references import ReferenceKind
from .references.models import owned_vdom


def vip_policy_references(config, references, relationship_context: RelationshipContext | None = None):
    """Return resolved policy IDs by VIP identity, retaining group traversal semantics."""
    relationship_context = relationship_context or build_relationship_context(config, references)
    if relationship_context.references is not references:
        raise ValueError("VIP consumers and relationship context must share the same ReferenceIndex")

    edge_specs = []
    policies = tuple(config.firewall.firewall_policies)
    policy_ids = {id(policy) for policy in policies}
    for policy in policies:
        vdom = owned_vdom(policy)
        if policy.policy_id is None or vdom is None:
            continue
        for family, field_name, vip_kind, group_kind, address_kind, address_group_kind in (
            (
                "ipv4",
                "dstaddr",
                ReferenceKind.VIP,
                ReferenceKind.VIP_GROUP,
                ReferenceKind.ADDRESS,
                ReferenceKind.ADDRESS_GROUP,
            ),
            (
                "ipv6",
                "dstaddr6",
                ReferenceKind.VIP6,
                ReferenceKind.VIP_GROUP6,
                ReferenceKind.ADDRESS6,
                ReferenceKind.ADDRESS_GROUP6,
            ),
        ):
            allowed_kinds = (vip_kind, group_kind, address_kind, address_group_kind)
            for occurrence in relationship_context.occurrences_from(policy, field_name=field_name):
                result = relationship_context.resolve_query(
                    scope=occurrence.scope,
                    name=occurrence.reference,
                    kinds=allowed_kinds,
                )
                if result.status.value != "Resolved" or result.kind not in {vip_kind, group_kind}:
                    continue
                edge_specs.append((
                    occurrence,
                    result,
                    f"vip_policy_{family}_group" if result.kind is group_kind else f"vip_policy_{family}_direct",
                ))

    for family, groups, vip_kind, group_kind, address_kind, address_group_kind in (
        (
            "ipv4",
            ipv4_vip_groups(config),
            ReferenceKind.VIP,
            ReferenceKind.VIP_GROUP,
            ReferenceKind.ADDRESS,
            ReferenceKind.ADDRESS_GROUP,
        ),
        (
            "ipv6",
            ipv6_vip_groups(config),
            ReferenceKind.VIP6,
            ReferenceKind.VIP_GROUP6,
            ReferenceKind.ADDRESS6,
            ReferenceKind.ADDRESS_GROUP6,
        ),
    ):
        allowed_kinds = (vip_kind, group_kind, address_kind, address_group_kind)
        for group in groups:
            for occurrence in relationship_context.occurrences_from(group, field_name="members"):
                result = relationship_context.resolve_query(
                    scope=occurrence.scope,
                    name=occurrence.reference,
                    kinds=allowed_kinds,
                )
                if result.status.value == "Resolved" and result.kind in {vip_kind, group_kind}:
                    edge_specs.append((occurrence, result, f"vip_group_{family}_member"))

    graph = relationship_context.graph_view("vip_policy_references", edge_specs)
    result: dict[tuple[str, str, str], tuple[int, ...]] = {}
    for family, vips, group_edge, policy_edge_direct, policy_edge_group in (
        (
            "ipv4",
            ipv4_vips(config),
            "vip_group_ipv4_member",
            "vip_policy_ipv4_direct",
            "vip_policy_ipv4_group",
        ),
        (
            "ipv6",
            ipv6_vips(config),
            "vip_group_ipv6_member",
            "vip_policy_ipv6_direct",
            "vip_policy_ipv6_group",
        ),
    ):
        edge_types = (group_edge, policy_edge_direct, policy_edge_group)
        consumers_by_object: dict[int, set[int]] = defaultdict(set)
        for vip in vips:
            vdom = owned_vdom(vip)
            if vdom is None:
                continue
            node = graph.node_for(vip)
            if node is None:
                continue
            dependencies = graph.get_dependencies(
                [node],
                direction="reverse",
                edge_types=edge_types,
            )[0]
            policy_objects = {
                id(item)
                for dependency_node in dependencies
                if (item := graph.object_for(dependency_node)) is not None and id(item) in policy_ids
            }
            consumers_by_object[id(vip)] = policy_objects

        for vip in vips:
            vdom = owned_vdom(vip)
            if vdom is None:
                continue
            policy_object_ids = consumers_by_object.get(id(vip), set())
            if not policy_object_ids:
                continue
            policy_ids_for_vip = []
            for policy in policies:
                if id(policy) in policy_object_ids and policy.policy_id is not None and policy.policy_id not in policy_ids_for_vip:
                    policy_ids_for_vip.append(policy.policy_id)
            if policy_ids_for_vip:
                result[(vdom, family, vip.name)] = tuple(policy_ids_for_vip)
    return result
