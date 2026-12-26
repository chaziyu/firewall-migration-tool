"""Check Point R81 NAT rules to PAN-OS 11.1 NAT rules."""

from __future__ import annotations

from typing import Any

from ..models import CPPANPlanItem
from .naming import DeterministicNamingRegistry, item_key
from .objects import ObjectPlanResult, ref_uid_name
from ...checkpoint_source_scope import ScopedCheckPointConfig
from ...checkpoint_static_match import resolve_index, special_any


def _resolve_single_addr(refs: list[Any] | None, objects: ObjectPlanResult) -> tuple[str | None, list[str], str | None]:
    if not refs:
        return "any", [], None
    if len(refs) != 1:
        return None, [], "NAT_MULTI_ADDRESS_UNSUPPORTED"
    uid, name = ref_uid_name(refs[0])
    if special_any(objects, uid, name):
        return "any", [], None
    item = resolve_index(objects, uid, name)
    if item is None:
        return None, [], "NAT_ADDRESS_UNRESOLVED"
    return item.target_name, [item.key], None


def _special_operand(refs, expected):
    if not refs or len(refs) != 1:
        return False
    ref = refs[0]
    uid, name = ref_uid_name(ref)
    kind = ref.get("type") if isinstance(ref, dict) else getattr(ref, "object_type", None)
    return bool(name and name.casefold() == expected and (not uid and kind in {None, expected} or kind == ("CpmiAnyObject" if expected == "any" else "CpmiOriginal")))



def plan_nat(
    scoped: ScopedCheckPointConfig,
    naming: DeterministicNamingRegistry,
    objects: ObjectPlanResult,
    target_vsys: str,
) -> list[CPPANPlanItem]:
    items: list[CPPANPlanItem] = []
    scope_label = scoped.scope_label

    ordered = sorted(
        scoped.nat_rules,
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
        raw_name = getattr(rule, "name", None) or f"nat_{getattr(rule, 'rule_number', None) or (idx + 1)}"
        uid = getattr(rule, "uid", None)

        if getattr(rule, "enabled", True) is False:
            items.append(
                CPPANPlanItem(
                    key=item_key(scope_label, "inactive_nat", uid or f"{idx}:{raw_name}"),
                    family="inactive_nat",
                    section="nat-rule",
                    source_scope=scope_label,
                    source_name=raw_name,
                    target_name=naming.allocate("inactive_nat", uid or f"{idx}:{raw_name}", raw_name, fallback="nat"),
                    target_vsys=target_vsys,
                    blockers=("SOURCE_ITEM_EXPLICITLY_DISABLED_NOT_RENDERED",),
                    source_order=idx,
                    source_path=f"nat-rule/{raw_name}",
                    source_kind="CPNATRule",
                )
            )
            continue

        row_key = item_key(scope_label, "nat", uid or f"{idx}:{raw_name}")
        target_name = naming.allocate("nat", uid or f"{idx}:{raw_name}", raw_name, fallback="nat")
        deps: list[str] = [previous_key] if previous_key else []
        blockers: list[str] = []
        if rule.enabled is not True:
            blockers.append("NAT_SOURCE_STATE_UNKNOWN")
        if not order_known:
            blockers.append("NAT_SOURCE_ORDER_UNKNOWN")
        if (getattr(rule, "method", None) or "").strip().lower() not in {"hide", "static"}:
            blockers.append("NAT_METHOD_UNSUPPORTED")
        if not rule.original_source or not rule.original_destination:
            blockers.append("NAT_ORIGINAL_MATCH_UNRESOLVED")
        blockers.extend(scoped.traffic_blockers)
        if getattr(rule, "translation_metadata", None):
            blockers.append("NAT_TRANSLATION_METADATA_UNVERIFIED")
        paths: list[tuple[str, ...]] = []

        if (getattr(rule, "original_service", None) and not _special_operand(rule.original_service, "any")
                or getattr(rule, "translated_service", None) and not _special_operand(rule.translated_service, "original")):
            blockers.append("NAT_SERVICE_TRANSLATION_UNSUPPORTED")

        orig_src, s_deps, err_os = _resolve_single_addr(getattr(rule, "original_source", None), objects)
        if err_os:
            blockers.append(err_os)
        deps.extend(s_deps)

        orig_dst, d_deps, err_od = _resolve_single_addr(getattr(rule, "original_destination", None), objects)
        if err_od:
            blockers.append(err_od)
        deps.extend(d_deps)

        trans_src_refs = getattr(rule, "translated_source", None)
        trans_dst_refs = getattr(rule, "translated_destination", None)
        if _special_operand(trans_src_refs, "original"):
            trans_src_refs = None
        if _special_operand(trans_dst_refs, "original"):
            trans_dst_refs = None
        if _special_operand(trans_src_refs, "any") or _special_operand(trans_dst_refs, "any"):
            blockers.append("NAT_TRANSLATION_TARGET_INVALID")
        method = (getattr(rule, "method", None) or "").strip().lower()

        trans_src, ts_deps, err_ts = (None, [], None)
        if trans_src_refs:
            trans_src, ts_deps, err_ts = _resolve_single_addr(trans_src_refs, objects)
            if err_ts:
                blockers.append(err_ts)
            deps.extend(ts_deps)

        trans_dst, td_deps, err_td = (None, [], None)
        if trans_dst_refs:
            trans_dst, td_deps, err_td = _resolve_single_addr(trans_dst_refs, objects)
            if err_td:
                blockers.append(err_td)
            deps.extend(td_deps)

        if not trans_src and not trans_dst:
            blockers.append("NAT_TRANSLATION_MISSING")
        if trans_src and trans_dst:
            blockers.append("COMBINED_SNAT_DNAT_UNSUPPORTED")
        if trans_dst:
            blockers.append("DNAT_POLICY_AND_INGRESS_EQUIVALENCE_UNVERIFIED")
        if trans_src and method == "static":
            blockers.append("STATIC_SNAT_REQUIRES_HOST_TO_HOST_PROOF")

        if not blockers:
            base = ("nat-rule", target_name)
            paths.extend(
                [
                    (*base, "from", "any"),
                    (*base, "to", "any"),
                    (*base, "source", orig_src or "any"),
                    (*base, "destination", orig_dst or "any"),
                    (*base, "service", "any"),
                ]
            )
            if trans_src and trans_src != "any":
                if method == "hide":
                    paths.append((*base, "source-translation", "dynamic-ip-and-port", "translated-address", trans_src))
                else:
                    paths.append((*base, "source-translation", "static-ip", "translated-address", trans_src))
            elif trans_dst and trans_dst != "any":
                paths.append((*base, "destination-translation", "translated-address", trans_dst))
            else:
                blockers.append("NAT_TRANSLATION_TARGET_INVALID")
                paths.clear()

        items.append(
            CPPANPlanItem(
                key=row_key,
                family="nat",
                section="nat-rule",
                source_scope=scope_label,
                source_name=raw_name,
                target_name=target_name,
                target_vsys=target_vsys,
                set_paths=tuple(paths),
                dependencies=tuple(dict.fromkeys(deps)),
                blockers=tuple(dict.fromkeys(blockers)),
                source_order=idx,
                source_path=f"nat-rule/{raw_name}",
                source_kind="CPNATRule",
            )
        )
        previous_key = row_key

    return items
