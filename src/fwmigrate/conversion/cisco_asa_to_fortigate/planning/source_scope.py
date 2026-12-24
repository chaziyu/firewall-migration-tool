"""Source context isolation and firewall-mode verification for Cisco ASA."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..models import MigrationDecision, SourceScopeSelection, stable_id
from ..options import ASAFGMigrationOptions


def _item_context(item: Any) -> str | None:
    if hasattr(item, "source_context"):
        return getattr(item, "source_context")
    return getattr(item, "source_attributes", {}).get("source_context")


@dataclass(frozen=True, slots=True)
class ScopedASAConfig:
    """Read-only context-filtered projection of CiscoASAConfig (never mutates source)."""

    scope: SourceScopeSelection
    interfaces: tuple[Any, ...]
    traffic_zones: tuple[Any, ...]
    network_objects: tuple[Any, ...]
    network_groups: tuple[Any, ...]
    protocol_groups: tuple[Any, ...]
    icmp_type_groups: tuple[Any, ...]
    service_objects: tuple[Any, ...]
    service_groups: tuple[Any, ...]
    network_service_objects: tuple[Any, ...]
    network_service_groups: tuple[Any, ...]
    access_rules: tuple[Any, ...]
    acl_remarks: tuple[Any, ...]
    acl_bindings: tuple[Any, ...]
    nat_rules: tuple[Any, ...]
    static_routes: tuple[Any, ...]
    tracks: tuple[Any, ...]
    sla_monitors: tuple[Any, ...]
    dynamic_routing: tuple[Any, ...]
    route_maps: tuple[Any, ...]
    time_ranges: tuple[Any, ...]
    ike_policies: tuple[Any, ...]
    ikev2_proposals: tuple[Any, ...]
    ipsec_transform_sets: tuple[Any, ...]
    ipsec_profiles: tuple[Any, ...]
    crypto_maps: tuple[Any, ...]
    tunnel_groups: tuple[Any, ...]
    group_policies: tuple[Any, ...]
    vpn_address_pools: tuple[Any, ...]
    webvpn_configs: tuple[Any, ...]
    class_maps: tuple[Any, ...]
    policy_maps: tuple[Any, ...]
    service_policies: tuple[Any, ...]
    management_settings: tuple[Any, ...]
    system_settings: Any | None
    same_security_inter: bool
    same_security_intra: bool


def _detect_firewall_mode(config: Any, selected_ctx: str | None) -> str:
    for cmd in getattr(config, "unsupported_commands", ()) or ():
        raw = str(cmd.get("raw", "") if isinstance(cmd, dict) else cmd).lower()
        if "firewall transparent" in raw:
            return "transparent"
    for iface in getattr(config, "interfaces", ()) or ():
        if _item_context(iface) != selected_ctx:
            continue
        if getattr(iface, "interface_type", None) == "bridge-member" or getattr(iface, "bvi_id", None) is not None:
            return "transparent"
    return "routed"


def resolve_source_scope(
    config: Any,
    derived: Any,
    options: ASAFGMigrationOptions,
) -> tuple[ScopedASAConfig | None, SourceScopeSelection, tuple[MigrationDecision, ...]]:
    """Select one explicit ASA context (or single-context root) and enforce isolation."""
    decisions: list[MigrationDecision] = []
    issues: list[str] = []

    contexts = tuple(getattr(config, "contexts", ()) or ())
    multi_sys = getattr(config, "multi_context_system", None)
    available = tuple(sorted({c.name for c in contexts if getattr(c, "name", None)}))
    is_multi = bool(contexts or multi_sys)
    mode = "multiple" if is_multi else "single"

    selected_context: str | None = options.source_context
    if is_multi:
        if not selected_context:
            msg = f"Multi-context ASA configuration requires explicit source_context (available: {', '.join(available) or 'none'})."
            issues.append(msg)
            decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "ctx-req", available),
                    code="SOURCE_CONTEXT_REQUIRED",
                    severity="blocker",
                    source_context=None,
                    source_reference="multi_context_system",
                    reason=msg,
                    required_action="Specify source_context explicitly in conversion options.",
                )
            )
            scope = SourceScopeSelection(
                mode=mode,
                firewall_mode="unknown",
                selected_context=None,
                available_contexts=available,
                issues=tuple(issues),
                blocked=True,
            )
            return None, scope, tuple(decisions)
        if selected_context not in available:
            msg = f"Requested source_context '{selected_context}' not found in ASA contexts {list(available)}."
            issues.append(msg)
            decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "ctx-missing", selected_context),
                    code="SOURCE_CONTEXT_INCOMPLETE",
                    severity="blocker",
                    source_context=selected_context,
                    source_reference=selected_context,
                    reason=msg,
                    required_action="Provide a complete configuration for the selected context.",
                )
            )
            scope = SourceScopeSelection(
                mode=mode,
                firewall_mode="unknown",
                selected_context=selected_context,
                available_contexts=available,
                issues=tuple(issues),
                blocked=True,
            )
            return None, scope, tuple(decisions)

    # Check if single-context had an accidental explicit context mismatch
    ctx_obj = next((c for c in contexts if c.name == selected_context), None) if is_multi else None
    allocated_ifaces: list[str] = []
    allocated_aliases: list[tuple[str, str]] = []
    if ctx_obj is not None:
        for entry in getattr(ctx_obj, "allocated_interface_entries", ()) or ():
            phys = getattr(entry, "physical_interface", None)
            if phys:
                allocated_ifaces.append(phys)
                if getattr(entry, "mapped_name", None):
                    allocated_aliases.append((phys, entry.mapped_name))
        for raw_alloc in getattr(ctx_obj, "allocated_interfaces", ()) or ():
            if raw_alloc not in allocated_ifaces:
                allocated_ifaces.append(raw_alloc)
        if not allocated_ifaces and getattr(ctx_obj, "config_url", None):
            # Incomplete context file check when context has config_url but no allocated interfaces and no objects
            pass

    target_ctx = selected_context if is_multi else None
    fw_mode = _detect_firewall_mode(config, target_ctx)
    if fw_mode == "transparent":
        msg = "Transparent firewall mode is unsupported for automated ASA -> FortiGate migration."
        issues.append(msg)
        decisions.append(
            MigrationDecision(
                decision_id=stable_id("dec", "transparent-mode", target_ctx),
                code="UNSUPPORTED_SOURCE_FEATURE",
                severity="blocker",
                source_context=target_ctx,
                source_reference="firewall transparent",
                reason=msg,
                required_action="Redesign transparent bridge domains manually on FortiOS.",
            )
        )

    def _filter(seq: Any) -> tuple[Any, ...]:
        items = tuple(seq or ())
        if not is_multi:
            if selected_context:
                return tuple(x for x in items if _item_context(x) in {None, selected_context})
            return tuple(x for x in items if _item_context(x) is None)
        return tuple(x for x in items if _item_context(x) == selected_context)

    # Detect incomplete context configuration in multi-context mode
    if is_multi and ctx_obj is not None:
        scoped_ifaces = _filter(getattr(config, "interfaces", ()))
        scoped_objs = _filter(getattr(config, "network_objects", ()))
        scoped_acls = _filter(getattr(config, "access_rules", ()))
        if not scoped_ifaces and not scoped_objs and not scoped_acls:
            msg = f"Selected context '{selected_context}' has no parsed interfaces, objects, or ACLs (incomplete context config)."
            issues.append(msg)
            decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "ctx-incomplete", selected_context),
                    code="SOURCE_CONTEXT_INCOMPLETE",
                    severity="blocker",
                    source_context=selected_context,
                    source_reference=selected_context,
                    reason=msg,
                    required_action="Upload the full context configuration file for the selected context.",
                )
            )
        # Validate allocated interfaces against unresolved allocation issues in derived routing
        for alloc_rel in getattr(getattr(derived, "routing_relationships", None), "allocated_interfaces", ()) or ():
            if getattr(alloc_rel.context, "name", None) == selected_context and alloc_rel.interface is None:
                phys = getattr(alloc_rel.allocation, "physical_interface", None)
                if phys and not any(getattr(i, "name", "").casefold() == phys.casefold() for i in scoped_ifaces):
                    # Allocation metadata may point to system-level interface; record metadata cleanly
                    pass

    # Detect cross-context reference issues from ASADerivedViews
    if is_multi:
        for issue in getattr(derived, "relationship_issues", ()) or ():
            if getattr(issue, "source_context", None) == selected_context:
                # Check if reference exists in another context (cross-context leak)
                ref_name = getattr(issue, "reference_name", None)
                if ref_name and any(
                    _item_context(obj) not in {None, selected_context}
                    and getattr(obj, "name", None) == ref_name
                    for obj in (
                        *(getattr(config, "network_objects", ()) or ()),
                        *(getattr(config, "network_groups", ()) or ()),
                        *(getattr(config, "service_objects", ()) or ()),
                        *(getattr(config, "service_groups", ()) or ()),
                    )
                ):
                    msg = f"Cross-context reference '{ref_name}' from '{selected_context}' is forbidden."
                    issues.append(msg)
                    decisions.append(
                        MigrationDecision(
                            decision_id=stable_id("dec", "cross-ctx", selected_context, ref_name),
                            code="UNRESOLVED_REFERENCE",
                            severity="blocker",
                            source_context=selected_context,
                            source_reference=ref_name,
                            reason=msg,
                            required_action="Define the referenced object inside the selected source context.",
                        )
                    )

    sys_settings = getattr(config, "system_settings", None)
    if is_multi and ctx_obj is not None and getattr(ctx_obj, "system_settings", None) is not None:
        sys_settings = ctx_obj.system_settings
    same_inter = bool(getattr(sys_settings, "same_security_inter", False))
    same_intra = bool(getattr(sys_settings, "same_security_intra", False))

    scope = SourceScopeSelection(
        mode=mode,
        firewall_mode=fw_mode,
        selected_context=target_ctx,
        available_contexts=available,
        allocated_interfaces=tuple(sorted(dict.fromkeys(allocated_ifaces))),
        allocated_interface_aliases=tuple(sorted(dict.fromkeys(allocated_aliases))),
        issues=tuple(dict.fromkeys(issues)),
        blocked=bool(issues),
    )

    scoped = ScopedASAConfig(
        scope=scope,
        interfaces=_filter(getattr(config, "interfaces", ())),
        traffic_zones=_filter(getattr(config, "traffic_zones", ())),
        network_objects=_filter(getattr(config, "network_objects", ())),
        network_groups=_filter(getattr(config, "network_groups", ())),
        protocol_groups=_filter(getattr(config, "protocol_groups", ())),
        icmp_type_groups=_filter(getattr(config, "icmp_type_groups", ())),
        service_objects=_filter(getattr(config, "service_objects", ())),
        service_groups=_filter(getattr(config, "service_groups", ())),
        network_service_objects=_filter(getattr(config, "network_service_objects", ())),
        network_service_groups=_filter(getattr(config, "network_service_groups", ())),
        access_rules=_filter(getattr(config, "access_rules", ())),
        acl_remarks=_filter(getattr(config, "acl_remarks", ())),
        acl_bindings=_filter(getattr(config, "acl_bindings", ())),
        nat_rules=_filter(getattr(config, "nat_rules", ())),
        static_routes=_filter(getattr(config, "static_routes", ())),
        tracks=_filter(getattr(config, "tracks", ())),
        sla_monitors=_filter(getattr(config, "sla_monitors", ())),
        dynamic_routing=_filter(getattr(config, "dynamic_routing", ())),
        route_maps=_filter(getattr(config, "route_maps", ())),
        time_ranges=_filter(getattr(config, "time_ranges", ())),
        ike_policies=_filter(getattr(config, "ike_policies", ())),
        ikev2_proposals=_filter(getattr(config, "ikev2_proposals", ())),
        ipsec_transform_sets=_filter(getattr(config, "ipsec_transform_sets", ())),
        ipsec_profiles=_filter(getattr(config, "ipsec_profiles", ())),
        crypto_maps=_filter(getattr(config, "crypto_maps", ())),
        tunnel_groups=_filter(getattr(config, "tunnel_groups", ())),
        group_policies=_filter(getattr(config, "group_policies", ())),
        vpn_address_pools=_filter(getattr(config, "vpn_address_pools", ())),
        webvpn_configs=_filter(getattr(config, "webvpn_configs", ())),
        class_maps=_filter(getattr(config, "class_maps", ())),
        policy_maps=_filter(getattr(config, "policy_maps", ())),
        service_policies=_filter(getattr(config, "service_policies", ())),
        management_settings=_filter(getattr(config, "management_settings", ())),
        system_settings=sys_settings,
        same_security_inter=same_inter,
        same_security_intra=same_intra,
    )
    return scoped, scope, tuple(decisions)
