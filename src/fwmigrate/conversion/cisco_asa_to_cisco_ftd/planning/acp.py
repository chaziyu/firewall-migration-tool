"""Cisco ASA ingress ACLs to FMC Access Control Policy and AccessRules."""

from __future__ import annotations

from typing import Any

from ..models import ASAFtdFinding, ASAFtdPlanItem
from ..options import ASAFtdMigrationOptions
from .naming import DeterministicNamingRegistry, item_key
from .objects import ObjectPlanResult, binding, fmc_operation, resolve_endpoint_to_fmc
from .services import ServicePlanResult, resolve_acl_service_to_fmc
from .source_scope import ScopedASAConfig
from .zones import ZonePlanResult, prove_egress_zone


def acp_key(scope_label: str, policy_name: str) -> str:
    return item_key(scope_label, "acp", policy_name)


def plan_new_acp(
    scope_label: str,
    options: ASAFtdMigrationOptions,
    domain_id: str,
    blockers: tuple[str, ...] = (),
) -> list[ASAFtdPlanItem]:
    policy_name = options.policy_name or "ASA_Migrated_ACP"
    key = acp_key(scope_label, policy_name)
    path = f"/api/fmc_config/v1/domain/{domain_id}/policy/accesspolicies"
    body = {
        "name": policy_name,
        "defaultAction": {"action": "BLOCK"},
        "type": "AccessPolicy",
    }
    return [
        ASAFtdPlanItem(
            key=key,
            family="acp",
            source_scope=scope_label,
            source_name=policy_name,
            target_name=policy_name,
            settings=(fmc_operation(key, path, body, "AccessPolicy"), ("fmc_type", "AccessPolicy")),
            dependencies=(),
            blockers=tuple(blockers),
            source_order=0,
            source_path="policy/accesspolicies",
            source_kind="AccessPolicy",
        )
    ]


def _classify_acl_roles(scoped: ScopedASAConfig) -> tuple[dict[str, list[Any]], dict[str, str]]:
    roles: dict[str, str] = {}
    ingress_bindings: dict[str, list[Any]] = {}

    for cm in scoped.crypto_maps:
        if getattr(cm, "acl_name", None):
            roles[cm.acl_name] = "crypto_acl"
    for iface in scoped.interfaces:
        if getattr(iface, "ipsec_policy_acl", None):
            roles[iface.ipsec_policy_acl] = "crypto_acl"
    for gp in scoped.group_policies:
        if getattr(gp, "vpn_filter_acl", None):
            roles[gp.vpn_filter_acl] = "vpn_filter"
        if getattr(gp, "split_tunnel_acl", None):
            roles[gp.split_tunnel_acl] = "split_tunnel"
    for nat in scoped.nat_rules:
        if getattr(nat, "access_list", None):
            roles[nat.access_list] = "nat_acl"
    for rm in scoped.route_maps:
        for rr in getattr(rm, "rules", ()) or ():
            for acl_n in getattr(rr, "match_acls", ()) or ():
                roles[acl_n] = "route_map_acl"

    for bnd in scoped.acl_bindings:
        direction = (getattr(bnd, "direction", None) or "").lower()
        if getattr(bnd, "control_plane", False):
            roles[bnd.acl_name] = "management_acl"
        elif direction == "global":
            roles[bnd.acl_name] = "global_acl"
        elif direction == "out":
            roles[bnd.acl_name] = "egress_interface_acl"
        elif direction == "in":
            roles[bnd.acl_name] = "ingress_interface_acl"
            ingress_bindings.setdefault(bnd.acl_name, []).append(bnd)

    return ingress_bindings, roles


def plan_access_rules(
    scoped: ScopedASAConfig,
    naming: DeterministicNamingRegistry,
    objects: ObjectPlanResult,
    services: ServicePlanResult,
    zones: ZonePlanResult,
    options: ASAFtdMigrationOptions,
    domain_id: str,
    context_blockers: tuple[str, ...],
) -> tuple[list[ASAFtdPlanItem], list[ASAFtdFinding]]:
    items: list[ASAFtdPlanItem] = []
    findings: list[ASAFtdFinding] = []
    scope_label = scoped.scope_label
    policy_name = options.policy_name or "ASA_Migrated_ACP"
    acp_container_key = acp_key(scope_label, policy_name)

    ingress_bindings, roles = _classify_acl_roles(scoped)
    global_acls = sorted(name for name, role in roles.items() if role == "global_acl")
    egress_acls = sorted(name for name, role in roles.items() if role == "egress_interface_acl")

    scope_blockers: list[str] = list(context_blockers)
    if global_acls:
        scope_blockers.append("GLOBAL_ACL_UNSUPPORTED")
        findings.append(
            ASAFtdFinding(
                code="GLOBAL_ACL_UNSUPPORTED",
                severity="warning",
                message=f"ASA global ACL(s) present ({', '.join(global_acls)}); ingress rule equivalence cannot be proven.",
                source_path="access-group/global",
                blocking=False,
            )
        )
    if egress_acls:
        scope_blockers.append("EGRESS_ACL_UNSUPPORTED")
        findings.append(
            ASAFtdFinding(
                code="EGRESS_ACL_UNSUPPORTED",
                severity="warning",
                message=f"ASA outbound ACL(s) present ({', '.join(egress_acls)}); outbound ACL migration is blocked.",
                source_path="access-group/out",
                blocking=False,
            )
        )
    if zones.has_dynamic_routing:
        findings.append(
            ASAFtdFinding(
                code="DYNAMIC_ROUTING_EGRESS_UNVERIFIED",
                severity="warning",
                message="Source ASA configures dynamic routing; verify FMC destination zones manually.",
                source_path="router",
                blocking=False,
            )
        )

    previous_key: str | None = None
    seq = 0

    for acl_name in sorted(ingress_bindings):
        bindings = ingress_bindings[acl_name]
        acl_rules = sorted(
            (r for r in scoped.access_rules if r.acl_name == acl_name),
            key=lambda r: (
                r.source_order if r.source_order is not None else 10**9,
                r.source_line_number if r.source_line_number is not None else 10**9,
                r.id,
            ),
        )
        for bnd in bindings:
            src_iface = (getattr(bnd, "interface", None) or "").strip()
            src_zone = zones.by_nameif.get(src_iface) or zones.by_hw_name.get(src_iface)

            for ace in acl_rules:
                order = seq
                seq += 1
                source_name = f"{src_iface}_{acl_name}_{ace.id}"
                if getattr(ace, "inactive", False):
                    inactive_key = item_key(scope_label, "inactive_policy", source_name)
                    items.append(
                        ASAFtdPlanItem(
                            key=inactive_key,
                            family="inactive_policy",
                            source_scope=scope_label,
                            source_name=source_name,
                            target_name=naming.allocate("inactive_policy", source_name, source_name, fallback="rule"),
                            blockers=("SOURCE_ITEM_EXPLICITLY_DISABLED_NOT_RENDERED",),
                            source_order=order,
                            source_path=f"access-list {acl_name}",
                            source_kind="CiscoAccessRule",
                        )
                    )
                    continue

                row_key = item_key(scope_label, "policy", source_name)
                target_name = naming.allocate("policy", source_name, source_name, fallback="rule")
                blockers = list(scope_blockers)
                deps: list[str] = []
                if options.target_mode == "new":
                    deps.append(acp_container_key)
                else:
                    blockers.append("EXISTING_TARGET_POLICY_INSERTION_NOT_PROVEN")
                if previous_key:
                    deps.append(previous_key)

                settings: tuple[tuple[str, Any], ...] = ()
                try:
                    if src_iface in zones.management_only_nameifs:
                        raise ValueError("MANAGEMENT_ONLY_INTERFACE_POLICY_UNSUPPORTED")
                    if src_zone is None or src_zone.blockers:
                        raise ValueError("MISSING_SOURCE_ZONE_MAPPING")
                    deps.append(src_zone.key)

                    if (getattr(ace, "acl_type", "extended") or "extended").lower() != "extended":
                        raise ValueError("STANDARD_ACL_UNSUPPORTED")
                    action_raw = (getattr(ace, "action", None) or "").lower()
                    if action_raw not in {"permit", "deny"}:
                        raise ValueError("UNSUPPORTED_ACL_ACTION")
                    if getattr(ace, "time_range", None):
                        raise ValueError("ACL_TIME_RANGE_UNSUPPORTED")
                    if getattr(ace, "user", None) or getattr(ace, "user_group", None) or getattr(ace, "security_group", None):
                        raise ValueError("ACL_IDENTITY_OR_SGT_UNSUPPORTED")
                    if any(
                        getattr(ace, attr, None)
                        for attr in (
                            "source_security_group_type",
                            "destination_security_group_type",
                            "icmp_object_group",
                        )
                    ):
                        raise ValueError("ACL_IDENTITY_OR_SGT_UNSUPPORTED")

                    src_nets, src_net_deps, _, src_err = resolve_endpoint_to_fmc(
                        getattr(ace, "source_endpoint", None), objects
                    )
                    if src_err:
                        raise ValueError(src_err)
                    deps.extend(src_net_deps)

                    dst_nets, dst_net_deps, dst_nets_ip, dst_err = resolve_endpoint_to_fmc(
                        getattr(ace, "destination_endpoint", None), objects
                    )
                    if dst_err:
                        raise ValueError(dst_err)
                    deps.extend(dst_net_deps)

                    dst_zone, egress_err = prove_egress_zone(
                        dst_nets_ip,
                        zones,
                        allow_default_route=options.allow_default_route_egress,
                    )
                    if egress_err or dst_zone is None:
                        raise ValueError(egress_err or "POLICY_EGRESS_ZONE_UNPROVEN")
                    deps.append(dst_zone.key)

                    dst_ports, svc_deps, svc_err = resolve_acl_service_to_fmc(
                        ace,
                        services,
                        naming,
                        scope_label=scope_label,
                        domain_id=domain_id,
                    )
                    if svc_err:
                        raise ValueError(svc_err)
                    deps.extend(svc_deps)

                    body: dict[str, Any] = {
                        "name": target_name,
                        "action": "ALLOW" if action_raw == "permit" else "BLOCK",
                        "enabled": True,
                        "type": "AccessRule",
                        "sourceZones": {"objects": [binding(src_zone.key, "SecurityZone")]},
                        "destinationZones": {"objects": [binding(dst_zone.key, "SecurityZone")]},
                        "sendEventsToFMC": bool(getattr(ace, "log_enabled", False)),
                        "logBegin": False,
                        "logEnd": bool(getattr(ace, "log_enabled", False)),
                        "logFiles": False,
                    }
                    if src_nets:
                        body["sourceNetworks"] = src_nets
                    if dst_nets:
                        body["destinationNetworks"] = dst_nets
                    if dst_ports:
                        body["destinationPorts"] = dst_ports

                    path = (
                        f"/api/fmc_config/v1/domain/{domain_id}/policy/accesspolicies/"
                        f"{{$response_binding: {acp_container_key}.id}}/accessrules"
                    )
                    settings = (fmc_operation(row_key, path, body, "AccessRule"), ("fmc_type", "AccessRule"))
                except ValueError as exc:
                    blockers.append(str(exc))

                row = ASAFtdPlanItem(
                    key=row_key,
                    family="policy",
                    source_scope=scope_label,
                    source_name=source_name,
                    target_name=target_name,
                    settings=settings,
                    dependencies=tuple(dict.fromkeys(deps)),
                    blockers=tuple(dict.fromkeys(blockers)),
                    source_order=order,
                    source_path=f"access-list {acl_name}",
                    source_kind="CiscoAccessRule",
                )
                items.append(row)
                previous_key = row_key

    return items, findings
