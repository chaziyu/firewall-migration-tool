"""Cisco ASA Section 1/2/3 NAT to FMC FTD NAT Policy and Auto/Manual NAT rules."""

from __future__ import annotations

from ipaddress import IPv4Address, IPv4Network, ip_address, ip_network
from typing import Any

from ..models import ASAFtdPlanItem
from ..options import ASAFtdMigrationOptions
from .naming import DeterministicNamingRegistry, item_key
from .objects import ObjectPlanResult, binding, fmc_operation
from .source_scope import ScopedASAConfig
from .zones import ZonePlanResult


def nat_policy_key(scope_label: str, nat_policy_name: str) -> str:
    return item_key(scope_label, "nat_policy", nat_policy_name)


def _resolve_nat_operand(
    token: str | None,
    objects: ObjectPlanResult,
) -> tuple[dict[str, Any] | None, tuple[str, ...], str | None]:
    """Resolve an ASA NAT address operand into an FMC single-object reference or inline literal."""
    if not token:
        return None, (), None
    cleaned = token.strip()
    lower = cleaned.lower()
    if lower in {"any", "any4"}:
        return None, (), None
    if lower == "any6":
        return None, (), "IPV6_NAT_UNSUPPORTED"
    if lower == "interface":
        return None, (), "INTERFACE_KEYWORD_REQUIRES_INTERFACE_PAT"

    # Named object or group
    for kind in ("network_object", "network_group"):
        item = objects.by_source_key.get((kind, cleaned))
        if item is not None:
            if item.blockers:
                return None, (), "NAT_OBJECT_BLOCKED"
            fmc_type = dict(item.settings).get("fmc_type", "Network")
            return binding(item.key, fmc_type), (item.key,), None

    # Literal IPv4 host or CIDR
    try:
        if "/" in cleaned:
            net = ip_network(cleaned, strict=False)
            if not isinstance(net, IPv4Network):
                return None, (), "IPV6_NAT_UNSUPPORTED"
            lit_type = "Host" if net.prefixlen == 32 else "Network"
            lit_val = str(net.network_address) if net.prefixlen == 32 else str(net)
            return {"type": lit_type, "value": lit_val}, (), None
        addr = ip_address(cleaned)
        if not isinstance(addr, IPv4Address):
            return None, (), "IPV6_NAT_UNSUPPORTED"
        return {"type": "Host", "value": str(addr)}, (), None
    except ValueError:
        return None, (), "NAT_OPERAND_UNRESOLVED"


def plan_nat_policy_and_rules(
    scoped: ScopedASAConfig,
    derived: Any,
    naming: DeterministicNamingRegistry,
    objects: ObjectPlanResult,
    zones: ZonePlanResult,
    options: ASAFtdMigrationOptions,
    domain_id: str,
    context_blockers: tuple[str, ...],
) -> list[ASAFtdPlanItem]:
    ctx = scoped.selected_context
    scope_label = scoped.scope_label
    derived_nat = getattr(derived, "nat", None)
    nat_rows = [r for r in (getattr(derived_nat, "rules", ()) or ()) if r.source_context == ctx]
    if not nat_rows:
        return []

    ordered_rows = sorted(
        nat_rows,
        key=lambda r: (
            r.effective_order is None,
            r.effective_order if r.effective_order is not None else 10**9,
            r.source_order if r.source_order is not None else 10**9,
            getattr(r.source_rule, "name", ""),
        ),
    )

    items: list[ASAFtdPlanItem] = []
    nat_policy_name = options.nat_policy_name or f"{options.policy_name or 'ASA_Migrated'}_NAT"
    nat_container_key = nat_policy_key(scope_label, nat_policy_name)

    if options.target_mode == "new":
        container_path = f"/api/fmc_config/v1/domain/{domain_id}/policy/ftdnatpolicies"
        container_body = {"name": nat_policy_name, "type": "FTDNatPolicy"}
        items.append(
            ASAFtdPlanItem(
                key=nat_container_key,
                family="nat_policy",
                source_scope=scope_label,
                source_name=nat_policy_name,
                target_name=nat_policy_name,
                settings=(
                    fmc_operation(nat_container_key, container_path, container_body, "FTDNatPolicy"),
                    ("fmc_type", "FTDNatPolicy"),
                ),
                dependencies=(),
                blockers=tuple(context_blockers),
                source_order=0,
                source_path="policy/ftdnatpolicies",
                source_kind="FTDNatPolicy",
            )
        )

    previous_manual_key: str | None = None

    for order, t_rule in enumerate(ordered_rows):
        rule = t_rule.source_rule
        rule_name = getattr(rule, "name", None) or f"nat_rule_{order + 1}"

        if getattr(rule, "inactive", False):
            items.append(
                ASAFtdPlanItem(
                    key=item_key(scope_label, "inactive_nat", f"{rule_name}_{order}"),
                    family="inactive_nat",
                    source_scope=scope_label,
                    source_name=rule_name,
                    target_name=naming.allocate("inactive_nat", f"{rule_name}_{order}", rule_name, fallback="nat"),
                    blockers=("SOURCE_ITEM_EXPLICITLY_DISABLED_NOT_RENDERED",),
                    source_order=order,
                    source_path=f"nat/{rule_name}",
                    source_kind="CiscoNATRule",
                )
            )
            continue

        row_key = item_key(scope_label, "nat", f"{rule_name}_{order}")
        target_name = naming.allocate("nat", f"{rule_name}_{order}", rule_name, fallback="nat_rule")
        blockers = list(context_blockers)
        deps: list[str] = []
        if options.target_mode == "new":
            deps.append(nat_container_key)
        else:
            blockers.append("EXISTING_TARGET_POLICY_INSERTION_NOT_PROVEN")

        settings: tuple[tuple[str, Any], ...] = ()
        section_raw = (t_rule.section or "").lower()

        try:
            if not t_rule.ordering_inputs.determinable or t_rule.ordering_status != "KNOWN":
                raise ValueError("NAT_ORDER_UNDETERMINED")
            if getattr(rule, "nat_exemption", False) or getattr(rule, "net_to_net", False):
                raise ValueError("UNSUPPORTED_NAT_SEMANTICS")
            if getattr(rule, "service_operand_1", None) or getattr(rule, "service_operand_2", None):
                raise ValueError("NAT_SERVICE_TRANSLATION_UNSUPPORTED")
            if getattr(rule, "original_service", None) or getattr(rule, "translated_service", None):
                raise ValueError("NAT_SERVICE_TRANSLATION_UNSUPPORTED")
            if getattr(rule, "pat_pool", None):
                raise ValueError("NAT_PAT_POOL_UNSUPPORTED")

            src_if_raw = getattr(rule, "source_interface", None)
            dst_if_raw = getattr(rule, "destination_interface", None)
            src_zone = zones.by_nameif.get(src_if_raw) or zones.by_hw_name.get(src_if_raw) if src_if_raw and src_if_raw.lower() != "any" else None
            dst_zone = zones.by_nameif.get(dst_if_raw) or zones.by_hw_name.get(dst_if_raw) if dst_if_raw and dst_if_raw.lower() != "any" else None
            if (src_if_raw and src_if_raw.lower() != "any" and (src_zone is None or src_zone.blockers)) or (
                dst_if_raw and dst_if_raw.lower() != "any" and (dst_zone is None or dst_zone.blockers)
            ):
                raise ValueError("NAT_INTERFACE_MAPPING_MISSING")
            if src_zone is not None:
                deps.append(src_zone.key)
            if dst_zone is not None:
                deps.append(dst_zone.key)

            src_mode = (getattr(rule, "source_mode", None) or "").lower()
            if src_mode not in {"static", "dynamic"} and not getattr(rule, "identity_nat", False):
                raise ValueError("NAT_TRANSLATION_MODE_UNKNOWN")
            nat_type = "STATIC" if (src_mode == "static" or getattr(rule, "identity_nat", False)) else "DYNAMIC"
            use_iface_pat = (getattr(rule, "mapped_source_mode", None) or "").lower() == "interface" or (
                (getattr(rule, "mapped_source", None) or "").strip().lower() == "interface"
            )

            if section_raw == "object":
                # Section 2: FMC Auto/Object NAT
                if getattr(rule, "destination_mode", None):
                    raise ValueError("AUTO_NAT_DESTINATION_MODE_UNSUPPORTED")
                owner_name = getattr(rule, "owning_object", None) or getattr(rule, "real_source", None)
                orig_ref, orig_deps, orig_err = _resolve_nat_operand(owner_name, objects)
                if orig_err or orig_ref is None or not orig_deps:
                    raise ValueError(orig_err or "AUTO_NAT_OWNING_OBJECT_UNRESOLVED")
                deps.extend(orig_deps)

                body: dict[str, Any] = {
                    "type": "FTDAutoNatRule",
                    "natType": nat_type,
                    "originalNetwork": orig_ref,
                }
                if use_iface_pat:
                    body["interfaceInTranslatedNetwork"] = True
                elif getattr(rule, "identity_nat", False):
                    body["translatedNetwork"] = orig_ref
                else:
                    trans_ref, trans_deps, trans_err = _resolve_nat_operand(getattr(rule, "mapped_source", None), objects)
                    if trans_err or trans_ref is None:
                        raise ValueError(trans_err or "NAT_TRANSLATED_SOURCE_UNRESOLVED")
                    deps.extend(trans_deps)
                    body["translatedNetwork"] = trans_ref

                if src_zone is not None:
                    body["sourceInterface"] = binding(src_zone.key, "SecurityZone")
                if dst_zone is not None:
                    body["destinationInterface"] = binding(dst_zone.key, "SecurityZone")
                if getattr(rule, "dns", False):
                    body["dns"] = True
                if getattr(rule, "no_proxy_arp", False):
                    body["noProxyArp"] = True
                if getattr(rule, "route_lookup", False):
                    body["routeLookup"] = True

                path = (
                    f"/api/fmc_config/v1/domain/{domain_id}/policy/ftdnatpolicies/"
                    f"{{$response_binding: {nat_container_key}.id}}/autonatrules"
                )
                settings = (fmc_operation(row_key, path, body, "FTDAutoNatRule"), ("fmc_type", "FTDAutoNatRule"))
            elif section_raw in {"manual", "after-auto", "after_auto"}:
                # Section 1 (BEFORE_AUTO) & Section 3 (AFTER_AUTO): FMC Manual/Twice NAT
                if previous_manual_key:
                    deps.append(previous_manual_key)
                fmc_section = "BEFORE_AUTO" if section_raw == "manual" else "AFTER_AUTO"

                orig_src, orig_src_deps, err1 = _resolve_nat_operand(getattr(rule, "real_source", None), objects)
                if err1:
                    raise ValueError(err1)
                deps.extend(orig_src_deps)

                orig_dst, orig_dst_deps, err2 = _resolve_nat_operand(getattr(rule, "real_destination", None), objects)
                if err2:
                    raise ValueError(err2)
                deps.extend(orig_dst_deps)

                trans_dst, trans_dst_deps, err3 = _resolve_nat_operand(getattr(rule, "mapped_destination", None), objects)
                if err3:
                    raise ValueError(err3)
                deps.extend(trans_dst_deps)

                body = {
                    "type": "FTDManualNatRule",
                    "section": fmc_section,
                    "natType": nat_type,
                    "enabled": True,
                }
                if src_zone is not None:
                    body["sourceInterface"] = binding(src_zone.key, "SecurityZone")
                if dst_zone is not None:
                    body["destinationInterface"] = binding(dst_zone.key, "SecurityZone")
                if orig_src is not None:
                    body["originalSource"] = orig_src
                if use_iface_pat:
                    body["interfaceInTranslatedSource"] = True
                elif getattr(rule, "identity_nat", False) and orig_src is not None:
                    body["translatedSource"] = orig_src
                elif getattr(rule, "mapped_source", None):
                    trans_src, trans_src_deps, err4 = _resolve_nat_operand(getattr(rule, "mapped_source", None), objects)
                    if err4:
                        raise ValueError(err4)
                    deps.extend(trans_src_deps)
                    if trans_src is not None:
                        body["translatedSource"] = trans_src

                if orig_dst is not None:
                    body["originalDestination"] = orig_dst
                if trans_dst is not None:
                    body["translatedDestination"] = trans_dst
                if getattr(rule, "dns", False):
                    body["dns"] = True
                if getattr(rule, "no_proxy_arp", False):
                    body["noProxyArp"] = True
                if getattr(rule, "route_lookup", False):
                    body["routeLookup"] = True

                path = (
                    f"/api/fmc_config/v1/domain/{domain_id}/policy/ftdnatpolicies/"
                    f"{{$response_binding: {nat_container_key}.id}}/manualnatrules"
                )
                settings = (fmc_operation(row_key, path, body, "FTDManualNatRule"), ("fmc_type", "FTDManualNatRule"))
                previous_manual_key = row_key
            else:
                raise ValueError("NAT_SECTION_UNKNOWN")
        except ValueError as exc:
            blockers.append(str(exc))

        items.append(
            ASAFtdPlanItem(
                key=row_key,
                family="nat",
                source_scope=scope_label,
                source_name=rule_name,
                target_name=target_name,
                settings=settings,
                dependencies=tuple(dict.fromkeys(deps)),
                blockers=tuple(dict.fromkeys(blockers)),
                source_order=order,
                source_path=f"nat/{rule_name}",
                source_kind="CiscoNATRule",
            )
        )

    return items
