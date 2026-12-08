"""Source context isolation and firewall-mode verification for ASA -> PAN-OS."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..models import MigrationDecision, SourceScopeSelection, stable_id
from ..options import ASAPAMigrationOptions


def _item_context(item: Any) -> str | None:
    if hasattr(item, "source_context"):
        return getattr(item, "source_context")
    return getattr(item, "source_attributes", {}).get("source_context")


@dataclass(frozen=True, slots=True)
class ScopedASAConfig:
    scope: SourceScopeSelection
    interfaces: tuple[Any, ...]
    traffic_zones: tuple[Any, ...]
    network_objects: tuple[Any, ...]
    network_groups: tuple[Any, ...]
    protocol_groups: tuple[Any, ...]
    icmp_type_groups: tuple[Any, ...]
    service_objects: tuple[Any, ...]
    service_groups: tuple[Any, ...]
    access_rules: tuple[Any, ...]
    acl_remarks: tuple[Any, ...]
    acl_bindings: tuple[Any, ...]
    nat_rules: tuple[Any, ...]
    static_routes: tuple[Any, ...]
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
    management_settings: tuple[Any, ...]
    system_settings: Any | None
    same_security_inter: bool
    same_security_intra: bool


def resolve_source_scope(
    config: Any,
    derived: Any,
    options: ASAPAMigrationOptions,
) -> tuple[ScopedASAConfig | None, SourceScopeSelection, tuple[MigrationDecision, ...]]:
    decisions: list[MigrationDecision] = []
    issues: list[str] = []

    contexts = tuple(getattr(config, "contexts", ()) or ())
    multi_sys = getattr(config, "multi_context_system", None)
    available = tuple(sorted({c.name for c in contexts if getattr(c, "name", None)}))
    is_multi = bool(contexts or multi_sys)
    mode = "multiple" if is_multi else "single"
    selected_context = options.source_context

    if is_multi and not selected_context:
        msg = f"Multi-context ASA requires explicit source_context (available: {', '.join(available) or 'none'})."
        issues.append(msg)
        decisions.append(
            MigrationDecision(
                decision_id=stable_id("dec", "pan-ctx-req", available),
                code="SOURCE_CONTEXT_REQUIRED",
                severity="blocker",
                source_context=None,
                source_reference="multi_context_system",
                reason=msg,
                required_action="Provide source_context explicitly.",
            )
        )
        scope = SourceScopeSelection(mode, "unknown", None, available, issues=tuple(issues), blocked=True)
        return None, scope, tuple(decisions)

    if is_multi and selected_context not in available:
        msg = f"Requested source_context '{selected_context}' not found in {list(available)}."
        issues.append(msg)
        decisions.append(
            MigrationDecision(
                decision_id=stable_id("dec", "pan-ctx-miss", selected_context),
                code="SOURCE_CONTEXT_INCOMPLETE",
                severity="blocker",
                source_context=selected_context,
                source_reference=str(selected_context),
                reason=msg,
                required_action="Supply complete context configuration.",
            )
        )
        scope = SourceScopeSelection(mode, "unknown", selected_context, available, issues=tuple(issues), blocked=True)
        return None, scope, tuple(decisions)

    target_ctx = selected_context if is_multi else None
    fw_mode = "routed"
    for cmd in getattr(config, "unsupported_commands", ()) or ():
        raw = str(cmd.get("raw", "") if isinstance(cmd, dict) else cmd).lower()
        if "firewall transparent" in raw:
            fw_mode = "transparent"
            break
    for iface in getattr(config, "interfaces", ()) or ():
        if _item_context(iface) == target_ctx and (
            getattr(iface, "interface_type", None) == "bridge-member" or getattr(iface, "bvi_id", None) is not None
        ):
            fw_mode = "transparent"
            break

    if fw_mode == "transparent":
        msg = "Transparent firewall mode is unsupported for ASA -> PAN-OS L3 migration."
        issues.append(msg)
        decisions.append(
            MigrationDecision(
                decision_id=stable_id("dec", "pan-transparent", target_ctx),
                code="UNSUPPORTED_SOURCE_FEATURE",
                severity="blocker",
                source_context=target_ctx,
                source_reference="firewall transparent",
                reason=msg,
                required_action="Redesign transparent bridge domains as L3/v-wire manually on PAN-OS.",
            )
        )

    def _filter(seq: Any) -> tuple[Any, ...]:
        items = tuple(seq or ())
        if not is_multi:
            if selected_context:
                return tuple(x for x in items if _item_context(x) in {None, selected_context})
            return tuple(x for x in items if _item_context(x) is None)
        return tuple(x for x in items if _item_context(x) == selected_context)

    ctx_obj = next((c for c in contexts if c.name == selected_context), None) if is_multi else None
    alloc_ifaces = tuple(
        sorted(
            {
                getattr(e, "physical_interface", None) or str(e)
                for e in (getattr(ctx_obj, "allocated_interface_entries", ()) or ())
                if getattr(e, "physical_interface", None)
            }
            | set(getattr(ctx_obj, "allocated_interfaces", ()) or ())
        )
    )

    if is_multi and ctx_obj is not None:
        if not _filter(getattr(config, "interfaces", ())) and not _filter(getattr(config, "network_objects", ())) and not _filter(getattr(config, "access_rules", ())):
            msg = f"Selected context '{selected_context}' has no parsed configuration."
            issues.append(msg)
            decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "pan-ctx-empty", selected_context),
                    code="SOURCE_CONTEXT_INCOMPLETE",
                    severity="blocker",
                    source_context=selected_context,
                    source_reference=str(selected_context),
                    reason=msg,
                    required_action="Upload complete context config.",
                )
            )

    sys_settings = getattr(config, "system_settings", None)
    if is_multi and ctx_obj is not None and getattr(ctx_obj, "system_settings", None) is not None:
        sys_settings = ctx_obj.system_settings

    scope = SourceScopeSelection(
        mode=mode,
        firewall_mode=fw_mode,
        selected_context=target_ctx,
        available_contexts=available,
        allocated_interfaces=alloc_ifaces,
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
        access_rules=_filter(getattr(config, "access_rules", ())),
        acl_remarks=_filter(getattr(config, "acl_remarks", ())),
        acl_bindings=_filter(getattr(config, "acl_bindings", ())),
        nat_rules=_filter(getattr(config, "nat_rules", ())),
        static_routes=_filter(getattr(config, "static_routes", ())),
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
        management_settings=_filter(getattr(config, "management_settings", ())),
        system_settings=sys_settings,
        same_security_inter=bool(getattr(sys_settings, "same_security_inter", False)),
        same_security_intra=bool(getattr(sys_settings, "same_security_intra", False)),
    )
    return scoped, scope, tuple(decisions)
