"""Read-only Junos relationships and derived views."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .relationships import build_juniper_dependencies
from .transform import (
    build_apbr_graph,
    build_compatibility_views,
    build_effective_object_views,
    build_inheritance_view,
    build_nat_usage,
    build_policy_relationships,
    build_secure_connect_graph,
    build_vpn_graph,
)
from .transform.effective_lookup import EffectiveJunosLookup
from .transform.effective_objects import effective_network_rows, effective_object_count, project_effective_objects
from .transform.resolution import resolve_junos_configuration


@dataclass(frozen=True)
class JuniperDerivedViews:
    interface_topology: tuple[dict[str, Any], ...] = ()
    zone_memberships: tuple[dict[str, Any], ...] = ()
    routing_instances: tuple[dict[str, Any], ...] = ()
    address_books: tuple[dict[str, Any], ...] = ()
    applications: tuple[dict[str, Any], ...] = ()
    policies: tuple[dict[str, Any], ...] = ()
    nat_rule_sets: tuple[dict[str, Any], ...] = ()
    vpn_relationships: tuple[dict[str, Any], ...] = ()
    dependencies: tuple[Any, ...] = ()
    inheritance: dict[str, tuple[dict[str, Any], ...]] = field(default_factory=dict)
    activation_directives: tuple[dict[str, Any], ...] = ()
    dhcp: tuple[dict[str, Any], ...] = ()
    access_profiles: tuple[dict[str, Any], ...] = ()
    firewall_users: tuple[dict[str, Any], ...] = ()
    apbr: tuple[dict[str, Any], ...] = ()
    remote_access: tuple[dict[str, Any], ...] = ()
    inheritance_view: dict[str, Any] = field(default_factory=dict)
    nat_usage: tuple[dict[str, Any], ...] = ()
    nat_pool_usage: tuple[dict[str, Any], ...] = ()
    policy_relationships: tuple[dict[str, Any], ...] = ()
    vpn_graph: tuple[dict[str, Any], ...] = ()
    secure_connect_graph: tuple[dict[str, Any], ...] = ()
    apbr_graph: tuple[dict[str, Any], ...] = ()
    _effective_objects: tuple[dict[str, Any], ...] = field(default=(), repr=False)
    _effective_explicit_config: Any = field(default=None, repr=False, compare=False)
    effective_network: tuple[dict[str, Any], ...] = ()
    effective_object_count: int = 0

    @property
    def effective_objects(self) -> tuple[dict[str, Any], ...]:
        # Preserve the existing tuple contract for Excel, diff and full reports.
        # Never memoize a large projection inside the core cache.
        if self._effective_explicit_config is not None:
            return project_effective_objects(self._effective_explicit_config, self._effective_explicit_config)
        return self._effective_objects


def build_juniper_derived_views(config: Any, source_commands=()) -> JuniperDerivedViews:
    """Resolve relationships from source state without changing ``config``."""
    resolution = resolve_junos_configuration(source_commands, borrow_readonly=True)
    inheritance_view = build_inheritance_view(source_commands, resolution=resolution)
    activation_statements = tuple({"context": item["context"], "target_path": item["path"],
                                   "origin": "activation"}
                                  for item in inheritance_view.get("inactive_hierarchies", ()))
    effective_lookup = EffectiveJunosLookup((*inheritance_view["effective_statements"], *activation_statements))
    policy_views_by_scope = {}
    nat_usage, nat_pool_usage, policy_views, vpn_graph, secure_connect, apbr_graph = [], [], [], [], [], []
    for context in config.iter_contexts():
        scope = context.name if context.context_type == "root" else f"{context.context_type} {context.name}"
        nat_view = build_nat_usage(context, scope, effective_lookup)
        nat_usage.extend(nat_view["rules"])
        nat_pool_usage.extend(nat_view["pool_usage"])
        policy_view = build_policy_relationships(context, scope, effective_lookup)
        policy_views_by_scope[scope] = policy_view
        policy_views.append({"context": scope, **policy_view})
        vpn_graph.extend(build_vpn_graph(context, scope, config.pki.certificates, effective_lookup))
        secure_connect.extend(build_secure_connect_graph(context, scope, config.pki.certificates, effective_lookup))
        apbr_graph.extend(build_apbr_graph(context, scope, effective_lookup))
    compatibility = build_compatibility_views(config, effective_lookup, policy_views=policy_views_by_scope)
    inheritance = {"effective_commands": tuple(item for item in inheritance_view["effective_statements"]
                                                if item["origin"] == "inherited-group"),
                   "candidates": inheritance_view["candidates"]}
    inheritance["effective_commands"] = tuple({**item, "path": item["target_path"]}
                                               for item in inheritance["effective_commands"])
    activation = tuple(item.model_dump(mode="python") for item in config.activation_directives)
    simple = not resolution.requires_effective_evaluation
    effective_rows = () if simple else build_effective_object_views(config, source_commands, resolution=resolution)
    network_rows = (effective_network_rows(config) if simple else
                    tuple(row for row in effective_rows if row.get("object_type") in {"interface", "security-zone"}))
    object_count = effective_object_count(config) if simple else len(effective_rows)
    return JuniperDerivedViews(
        **compatibility, dependencies=tuple(build_juniper_dependencies(config, effective_lookup)), inheritance=inheritance,
        activation_directives=activation, inheritance_view=inheritance_view, nat_usage=tuple(nat_usage),
        nat_pool_usage=tuple(nat_pool_usage),
        policy_relationships=tuple(policy_views), vpn_graph=tuple(vpn_graph),
        secure_connect_graph=tuple(secure_connect), apbr_graph=tuple(apbr_graph),
        _effective_objects=effective_rows, _effective_explicit_config=config if simple else None,
        effective_network=network_rows, effective_object_count=object_count)


__all__ = ["JuniperDerivedViews", "build_juniper_derived_views"]
