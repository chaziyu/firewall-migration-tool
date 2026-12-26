"""Check Point R81 NAT rules to FortiOS 7.4.6 Central NAT (ippool, vip, central-snat-map)."""

from __future__ import annotations

from typing import Any

from ..models import CPFGPlanItem
from .naming import DeterministicNamingRegistry, item_key
from .objects import ObjectPlanResult, ref_uid_name
from ...checkpoint_source_scope import ScopedCheckPointConfig
from ...checkpoint_static_match import resolve_index, special_any


def _resolve_single_addr(refs: list[Any] | None, objects: ObjectPlanResult) -> tuple[CPFGPlanItem | None, str | None]:
    if not refs:
        return None, None
    if len(refs) != 1:
        return None, "NAT_MULTI_ADDRESS_UNSUPPORTED"
    uid, name = ref_uid_name(refs[0])
    if special_any(objects, uid, name):
        return None, None
    item = resolve_index(objects, uid, name)
    if item is None:
        return None, "NAT_ADDRESS_UNRESOLVED"
    return item, None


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
    target_vdom: str,
) -> list[CPFGPlanItem]:
    items: list[CPFGPlanItem] = []
    scope_label = scoped.scope_label
    ordered = sorted(
        scoped.nat_rules,
        key=lambda r: (
            getattr(r, "rule_number", None) is None,
            getattr(r, "rule_number", None) or getattr(r, "order", None) or 0,
            getattr(r, "name", "") or "",
        ),
    )

    snat_seq = 1
    active_orders = [getattr(rule, "rule_number", None) for rule in ordered if rule.enabled is not False]
    order_known = all(type(value) is int and value > 0 for value in active_orders) and len(set(active_orders)) == len(active_orders)

    previous_snat: str | None = None
    for idx, rule in enumerate(ordered):
        raw_name = getattr(rule, "name", None) or f"nat_{getattr(rule, 'rule_number', None) or (idx + 1)}"
        uid = getattr(rule, "uid", None)

        if getattr(rule, "enabled", True) is False:
            items.append(
                CPFGPlanItem(
                    key=item_key(scope_label, "inactive_nat", uid or f"{idx}:{raw_name}"),
                    family="inactive_nat",
                    section="firewall central-snat-map",
                    source_scope=scope_label,
                    source_name=raw_name,
                    target_name=str(snat_seq),
                    target_vdom=target_vdom,
                    blockers=("SOURCE_ITEM_EXPLICITLY_DISABLED_NOT_RENDERED",),
                    source_order=idx,
                    source_path=f"nat-rule/{raw_name}",
                    source_kind="CPNATRule",
                )
            )
            snat_seq += 1
            continue

        row_key = item_key(scope_label, "nat", uid or f"{idx}:{raw_name}")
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
        deps: list[str] = []

        if (getattr(rule, "original_service", None) and not _special_operand(rule.original_service, "any")
                or getattr(rule, "translated_service", None) and not _special_operand(rule.translated_service, "original")):
            blockers.append("NAT_SERVICE_TRANSLATION_UNSUPPORTED")

        orig_src_item, err_os = _resolve_single_addr(getattr(rule, "original_source", None), objects)
        if err_os:
            blockers.append(err_os)
        elif orig_src_item is not None:
            deps.append(orig_src_item.key)

        orig_dst_item, err_od = _resolve_single_addr(getattr(rule, "original_destination", None), objects)
        if err_od:
            blockers.append(err_od)
        elif orig_dst_item is not None:
            deps.append(orig_dst_item.key)

        trans_src_refs = getattr(rule, "translated_source", None)
        trans_dst_refs = getattr(rule, "translated_destination", None)
        if _special_operand(trans_src_refs, "original"):
            trans_src_refs = None
        if _special_operand(trans_dst_refs, "original"):
            trans_dst_refs = None
        if _special_operand(trans_src_refs, "any") or _special_operand(trans_dst_refs, "any"):
            blockers.append("NAT_TRANSLATION_TARGET_INVALID")
        trans_src_item, err_ts = _resolve_single_addr(trans_src_refs, objects)
        if err_ts:
            blockers.append(err_ts)
        elif trans_src_item is not None:
            deps.append(trans_src_item.key)
        trans_dst_item, err_td = _resolve_single_addr(trans_dst_refs, objects)
        if err_td:
            blockers.append(err_td)
        elif trans_dst_item is not None:
            deps.append(trans_dst_item.key)

        if trans_src_item is None and trans_dst_item is None:
            blockers.append("NAT_TRANSLATION_MISSING")
        if trans_src_item is not None and trans_dst_item is not None:
            blockers.append("COMBINED_SNAT_DNAT_UNSUPPORTED")

        if trans_dst_item is not None and trans_src_item is None:
            blockers.append("DNAT_POLICY_AND_INGRESS_EQUIVALENCE_UNVERIFIED")
            # DNAT -> firewall vip
            vip_name = naming.allocate("vip", uid or f"{idx}:{raw_name}", f"vip_{raw_name}", max_length=35, fallback="vip")
            ext_ip = objects.single_host_ip.get(orig_dst_item.key) if orig_dst_item else None
            mapped_ip = objects.single_host_ip.get(trans_dst_item.key)
            if not ext_ip or not mapped_ip:
                blockers.append("DNAT_REQUIRES_SINGLE_HOST_IPV4")
            settings: list[tuple[str, tuple[str, ...]]] = []
            if not blockers and ext_ip and mapped_ip:
                settings = [
                    ("type", ("static-nat",)),
                    ("extip", (ext_ip,)),
                    ("mappedip", (mapped_ip,)),
                    ("extintf", ("any",)),
                    ("arp-reply", ("disable",)),
                    ("nat-source-vip", ("disable",)),
                    ("portforward", ("disable",)),
                    ("status", ("enable",)),
                ]
            items.append(
                CPFGPlanItem(
                    key=row_key,
                    family="vip",
                    section="firewall vip",
                    source_scope=scope_label,
                    source_name=raw_name,
                    target_name=vip_name,
                    target_vdom=target_vdom,
                    settings=tuple(settings),
                    dependencies=tuple(dict.fromkeys(deps)),
                    blockers=tuple(dict.fromkeys(blockers)),
                    source_order=idx,
                    source_path=f"nat-rule/{raw_name}",
                    source_kind="CPNATRule",
                )
            )
            continue

        # SNAT -> ippool + central-snat-map
        method = (getattr(rule, "method", None) or "").strip().lower()
        pool_type = "overload" if method == "hide" else "one-to-one"
        bounds = objects.ip_range_bounds.get(trans_src_item.key) if trans_src_item else None
        if method == "static" and (orig_src_item is None or trans_src_item is None or
                orig_src_item.key not in objects.single_host_ip or trans_src_item.key not in objects.single_host_ip):
            blockers.append("STATIC_SNAT_REQUIRES_HOST_TO_HOST_PROOF")
        if not blockers and bounds is None:
            blockers.append("SNAT_TRANSLATED_ADDRESS_REQUIRES_IPV4_RANGE")

        snat_deps = list(deps)
        if previous_snat:
            snat_deps.append(previous_snat)
        snat_settings: list[tuple[str, tuple[str, ...]]] = []
        if not blockers and bounds is not None:
            pool_name = naming.allocate("ip_pool", uid or f"{idx}:{raw_name}", f"pool_{raw_name}", max_length=35, fallback="pool")
            pool_key = item_key(scope_label, "ip_pool", uid or f"{idx}:{raw_name}")
            items.append(
                CPFGPlanItem(
                    key=pool_key,
                    family="ip_pool",
                    section="firewall ippool",
                    source_scope=scope_label,
                    source_name=raw_name,
                    target_name=pool_name,
                    target_vdom=target_vdom,
                    settings=(
                        ("type", (pool_type,)),
                        ("startip", (bounds[0],)),
                        ("endip", (bounds[1],)),
                        ("arp-reply", ("disable",)),
                    ),
                    source_order=idx,
                    source_path=f"nat-rule/{raw_name}",
                    source_kind="CPNATRule",
                )
            )
            snat_deps.append(pool_key)
            snat_settings = [
                ("orig-addr", (orig_src_item.target_name if orig_src_item else "all",)),
                ("dst-addr", (orig_dst_item.target_name if orig_dst_item else "all",)),
                ("srcintf", ("any",)),
                ("dstintf", ("any",)),
                ("nat", ("enable",)),
                ("nat-ippool", (pool_name,)),
                ("status", ("enable",)),
            ]

        items.append(
            CPFGPlanItem(
                key=row_key,
                family="nat",
                section="firewall central-snat-map",
                source_scope=scope_label,
                source_name=raw_name,
                target_name=str(snat_seq),
                target_vdom=target_vdom,
                settings=tuple(snat_settings),
                dependencies=tuple(dict.fromkeys(snat_deps)),
                blockers=tuple(dict.fromkeys(blockers)),
                source_order=idx,
                source_path=f"nat-rule/{raw_name}",
                source_kind="CPNATRule",
            )
        )
        snat_seq += 1
        previous_snat = row_key

    return items
