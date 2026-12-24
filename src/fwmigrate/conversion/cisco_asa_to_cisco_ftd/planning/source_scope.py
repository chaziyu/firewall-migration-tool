"""Source context isolation and firewall-mode verification for Cisco ASA."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..models import ASAFtdFinding


def _item_context(item: Any) -> str | None:
    if hasattr(item, "source_context"):
        return getattr(item, "source_context")
    return getattr(item, "source_attributes", {}).get("source_context")


@dataclass(frozen=True, slots=True)
class ScopedASAConfig:
    """Read-only context-filtered projection of CiscoASAConfig (never mutates source)."""

    scope_label: str
    mode: str
    firewall_mode: str
    selected_context: str | None
    available_contexts: tuple[str, ...]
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
    dynamic_routing: tuple[Any, ...]
    route_maps: tuple[Any, ...]
    time_ranges: tuple[Any, ...]
    crypto_maps: tuple[Any, ...]
    group_policies: tuple[Any, ...]
    same_security_inter: bool
    same_security_intra: bool


def available_contexts(config: Any) -> tuple[str, ...]:
    contexts = tuple(getattr(config, "contexts", ()) or ())
    return tuple(sorted({c.name for c in contexts if getattr(c, "name", None)}))


def source_scopes(config: Any) -> tuple[str, ...]:
    available = available_contexts(config)
    if available:
        return available
    if getattr(config, "multi_context_system", None) is not None:
        return ()
    return ("single",)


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
    requested_context: str | None,
) -> tuple[ScopedASAConfig | None, ASAFtdFinding | None]:
    """Select one explicit ASA context (or single-context root) and enforce routed mode."""
    contexts = tuple(getattr(config, "contexts", ()) or ())
    multi_sys = getattr(config, "multi_context_system", None)
    available = available_contexts(config)
    is_multi = bool(contexts or multi_sys)
    mode = "multiple" if is_multi else "single"

    selected_context: str | None = requested_context
    if is_multi:
        if not selected_context:
            return None, ASAFtdFinding(
                code="SOURCE_CONTEXT_REQUIRED",
                severity="error",
                message=(
                    "Multi-context ASA configuration requires an explicit source_context "
                    f"(available: {', '.join(available) or 'none'})."
                ),
                source_path="multi_context_system",
                source_name="multi_context_system",
                blocking=True,
            )
        if selected_context not in available:
            return None, ASAFtdFinding(
                code="SOURCE_CONTEXT_UNKNOWN",
                severity="error",
                message=f"Requested source_context '{selected_context}' not found in ASA contexts {list(available)}.",
                source_path="contexts",
                source_name=selected_context,
                blocking=True,
            )
    else:
        if selected_context in {"single", "root", ""}:
            selected_context = None
        elif selected_context is not None:
            known = {_item_context(x) for x in (getattr(config, "interfaces", ()) or ())}
            if selected_context not in known:
                return None, ASAFtdFinding(
                    code="SOURCE_CONTEXT_UNKNOWN",
                    severity="error",
                    message=f"Requested source_context '{selected_context}' does not exist in single-context ASA configuration.",
                    source_path="contexts",
                    source_name=selected_context,
                    blocking=True,
                )

    firewall_mode = _detect_firewall_mode(config, selected_context)
    if firewall_mode == "transparent":
        return None, ASAFtdFinding(
            code="TRANSPARENT_FIREWALL_UNSUPPORTED",
            severity="error",
            message="Cisco ASA transparent firewall mode (BVI/bridge-group) is not supported for FMC routed migration.",
            source_path="firewall_mode",
            source_name=selected_context or "single",
            blocking=True,
        )

    def _keep(items: Any) -> tuple[Any, ...]:
        return tuple(item for item in (items or ()) if _item_context(item) == selected_context)

    sys_settings = getattr(config, "system_settings", None)
    if is_multi and selected_context:
        ctx_obj = next((c for c in contexts if getattr(c, "name", None) == selected_context), None)
        if ctx_obj is not None and getattr(ctx_obj, "system_settings", None) is not None:
            sys_settings = ctx_obj.system_settings
        elif _item_context(sys_settings) not in {None, selected_context}:
            sys_settings = None

    same_inter = bool(getattr(sys_settings, "same_security_traffic_inter_interface", False)) if sys_settings else False
    same_intra = bool(getattr(sys_settings, "same_security_traffic_intra_interface", False)) if sys_settings else False

    scope_label = selected_context or "single"
    return (
        ScopedASAConfig(
            scope_label=scope_label,
            mode=mode,
            firewall_mode=firewall_mode,
            selected_context=selected_context,
            available_contexts=available,
            interfaces=_keep(getattr(config, "interfaces", ())),
            traffic_zones=_keep(getattr(config, "traffic_zones", ())),
            network_objects=_keep(getattr(config, "network_objects", ())),
            network_groups=_keep(getattr(config, "network_groups", ())),
            protocol_groups=_keep(getattr(config, "protocol_groups", ())),
            icmp_type_groups=_keep(getattr(config, "icmp_type_groups", ())),
            service_objects=_keep(getattr(config, "service_objects", ())),
            service_groups=_keep(getattr(config, "service_groups", ())),
            network_service_objects=_keep(getattr(config, "network_service_objects", ())),
            network_service_groups=_keep(getattr(config, "network_service_groups", ())),
            access_rules=_keep(getattr(config, "access_rules", ())),
            acl_remarks=_keep(getattr(config, "acl_remarks", ())),
            acl_bindings=_keep(getattr(config, "acl_bindings", ())),
            nat_rules=_keep(getattr(config, "nat_rules", ())),
            static_routes=_keep(getattr(config, "static_routes", ())),
            dynamic_routing=_keep(getattr(config, "dynamic_routing", ())),
            route_maps=_keep(getattr(config, "route_maps", ())),
            time_ranges=_keep(getattr(config, "time_ranges", ())),
            crypto_maps=_keep(getattr(config, "crypto_maps", ())),
            group_policies=_keep(getattr(config, "group_policies", ())),
            same_security_inter=same_inter,
            same_security_intra=same_intra,
        ),
        None,
    )
