"""Check Point R81 Access Control rules to PAN-OS 11.1 security rules."""

from __future__ import annotations

from typing import Any

from ..models import CPPANPlanItem
from .naming import DeterministicNamingRegistry, item_key
from .objects import ObjectPlanResult, ref_uid_name
from .services import ServicePlanResult, ensure_predefined_service
from .source_scope import ScopedCheckPointConfig


def _action_to_pan(action_ref: Any) -> str | None:
    _, name = ref_uid_name(action_ref)
    if not name:
        return None
    lower = name.strip().lower()
    if lower in {"accept", "allow"}:
        return "allow"
    if lower == "drop":
        return "drop"
    return None


def _resolve_addr_refs(
    refs: list[Any] | None,
    objects: ObjectPlanResult,
) -> tuple[list[str], list[str], str | None]:
    if not refs:
        return [], [], "POLICY_ADDRESS_MATCH_UNRESOLVED"
    names: list[str] = []
    deps: list[str] = []
    for ref in refs:
        uid, name = ref_uid_name(ref)
        if (name or "").strip().lower() == "any":
            return ["any"], [], None
        item = objects.by_uid.get(uid) if uid else (objects.by_name.get(name.casefold()) if name else None)
        if item is None:
            return [], [], "POLICY_ADDRESS_UNRESOLVED"
        deps.append(item.key)
        names.append(item.target_name)
    return list(dict.fromkeys(names)), list(dict.fromkeys(deps)), None


def _resolve_service_refs(
    refs: list[Any] | None,
    services: ServicePlanResult,
    naming: DeterministicNamingRegistry,
    *,
    scope_label: str,
    target_vsys: str,
) -> tuple[list[str], list[str], str | None]:
    if not refs:
        return [], [], "POLICY_SERVICE_MATCH_UNRESOLVED"
    names: list[str] = []
    deps: list[str] = []
    for ref in refs:
        uid, name = ref_uid_name(ref)
        if (name or "").strip().lower() == "any":
            return ["any"], [], None
        item = services.by_uid.get(uid) if uid else (services.by_name.get(name.casefold()) if name else None)
        if item is None and name and not uid:
            item = ensure_predefined_service(
                services, naming, scope_label=scope_label, target_vsys=target_vsys, name=name
            )
        if item is None:
            return [], [], "POLICY_SERVICE_UNRESOLVED_OR_UNSUPPORTED"
        deps.append(item.key)
        names.append(item.target_name)
    return list(dict.fromkeys(names)), list(dict.fromkeys(deps)), None


def plan_policies(
    scoped: ScopedCheckPointConfig,
    naming: DeterministicNamingRegistry,
    objects: ObjectPlanResult,
    services: ServicePlanResult,
    target_vsys: str,
) -> list[CPPANPlanItem]:
    items: list[CPPANPlanItem] = []
    scope_label = scoped.scope_label

    ordered = sorted(
        scoped.access_rules,
        key=lambda r: (
            getattr(r, "rule_number", None) is None,
            getattr(r, "rule_number", None) or getattr(r, "order", None) or 0,
            getattr(r, "name", "") or "",
        ),
    )

    active_orders = [getattr(rule, "rule_number", None) for rule in ordered if rule.enabled is not False]
    order_known = all(type(value) is int and value > 0 for value in active_orders) and len(set(active_orders)) == len(active_orders)
    previous_key: str | None = None
    for idx, rule in enumerate(ordered):
        raw_name = getattr(rule, "name", None) or f"rule_{getattr(rule, 'rule_number', None) or (idx + 1)}"
        uid = getattr(rule, "uid", None)

        if getattr(rule, "enabled", True) is False:
            items.append(
                CPPANPlanItem(
                    key=item_key(scope_label, "inactive_policy", uid or f"{idx}:{raw_name}"),
                    family="inactive_policy",
                    section="security-rule",
                    source_scope=scope_label,
                    source_name=raw_name,
                    target_name=naming.allocate("inactive_policy", uid or f"{idx}:{raw_name}", raw_name, fallback="rule"),
                    target_vsys=target_vsys,
                    blockers=("SOURCE_ITEM_EXPLICITLY_DISABLED_NOT_RENDERED",),
                    source_order=idx,
                    source_path=f"access-rule/{raw_name}",
                    source_kind="CPAccessRule",
                )
            )
            continue

        row_key = item_key(scope_label, "policy", uid or f"{idx}:{raw_name}")
        target_name = naming.allocate("policy", uid or f"{idx}:{raw_name}", raw_name, fallback="rule")
        deps: list[str] = [previous_key] if previous_key else []
        blockers: list[str] = []
        if rule.enabled is not True:
            blockers.append("POLICY_SOURCE_STATE_UNKNOWN")
        if not order_known:
            blockers.append("POLICY_SOURCE_ORDER_UNKNOWN")
        if getattr(rule, "install_on", None):
            blockers.append("POLICY_GATEWAY_APPLICABILITY_UNVERIFIED")
        if getattr(rule, "action_settings", None):
            blockers.append("POLICY_ACTION_SETTINGS_UNVERIFIED")
        paths: list[tuple[str, ...]] = []

        if getattr(rule, "inline_layer", None):
            blockers.append("INLINE_LAYER_UNSUPPORTED")
        if any(getattr(rule, f, False) for f in ("source_negate", "destination_negate", "service_negate", "content_negate")):
            blockers.append("NEGATED_POLICY_CRITERIA_UNSUPPORTED")
        if getattr(rule, "content", None) or getattr(rule, "services_and_applications", None):
            blockers.append("APPLICATION_OR_CONTENT_FILTERING_UNSUPPORTED")
        if getattr(rule, "vpn", None):
            blockers.append("POLICY_VPN_CONSTRAINT_UNSUPPORTED")
        if getattr(rule, "time", None):
            blockers.append("POLICY_TIME_SCHEDULE_UNSUPPORTED")

        pan_action = _action_to_pan(getattr(rule, "action", None))
        if pan_action is None:
            blockers.append("POLICY_ACTION_UNSUPPORTED")

        src_vals, src_deps, src_err = _resolve_addr_refs(getattr(rule, "source", None), objects)
        if src_err:
            blockers.append(src_err)
        deps.extend(src_deps)

        dst_vals, dst_deps, dst_err = _resolve_addr_refs(getattr(rule, "destination", None), objects)
        if dst_err:
            blockers.append(dst_err)
        deps.extend(dst_deps)

        svc_vals, svc_deps, svc_err = _resolve_service_refs(
            getattr(rule, "service", None),
            services,
            naming,
            scope_label=scope_label,
            target_vsys=target_vsys,
        )
        if svc_err:
            blockers.append(svc_err)
        deps.extend(svc_deps)

        if not blockers and pan_action:
            base = ("security-rule", target_name)
            paths.extend(
                [
                    (*base, "from", "any"),
                    (*base, "to", "any"),
                    *[(*base, "source", v) for v in src_vals],
                    *[(*base, "destination", v) for v in dst_vals],
                    (*base, "application", "any"),
                    *[(*base, "service", v) for v in svc_vals],
                    (*base, "action", pan_action),
                ]
            )
            _, track_name = ref_uid_name(getattr(rule, "track", None))
            if track_name and track_name.strip().lower() in {"log", "detailed log", "full log"}:
                paths.append((*base, "log-end", "yes"))
            if getattr(rule, "comments", None):
                paths.append((*base, "description", str(rule.comments)[:255]))

        items.append(
            CPPANPlanItem(
                key=row_key,
                family="policy",
                section="security-rule",
                source_scope=scope_label,
                source_name=raw_name,
                target_name=target_name,
                target_vsys=target_vsys,
                set_paths=tuple(paths),
                settings=(("action", pan_action),) if pan_action else (),
                dependencies=tuple(dict.fromkeys(deps)),
                blockers=tuple(dict.fromkeys(blockers)),
                source_order=idx,
                source_path=f"access-rule/{raw_name}",
                source_kind="CPAccessRule",
            )
        )
        previous_key = row_key

    return items
