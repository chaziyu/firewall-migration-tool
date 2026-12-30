"""Compatibility entry point and domain-specific reference resolvers."""

from __future__ import annotations

from typing import Any

from ...model.config import FortiGateConfig
from ...model.common.scope import source_scope

from .models import (
    AdministratorRemoteGroupResolution,
    ReferenceIndex,
    ReferenceKind,
    RemoteGroupMatch,
)
from .registration import build_reference_index as build_reference_index
from .scope import reference_scope_for


def resolve_ipam_pool(ipam, name):
    if not name:
        return None
    matches = [pool for pool in ipam.pools if pool.name == name]
    if len(matches) == 1:
        return "MATCHED"
    if len(matches) > 1:
        return "AMBIGUOUS"
    return "Missing from source (backup may be incomplete)"

def resolve_sdwan_service_sla(
    sdwan: Any,
    sla: Any,
    *,
    index: Any | None = None,
) -> tuple[str, Any | None]:
    """Resolve a service SLA selector to one target in its owning VDOM."""
    if not sla.health_check:
        return "Missing health check", None
    health_checks = (
        index.health_checks_by_name.get(sla.health_check, ())
        if index is not None
        else [item for item in sdwan.health_checks if item.name == sla.health_check]
    )
    if not health_checks:
        return "Missing health check", None
    if len(health_checks) > 1:
        return "Ambiguous health check", None
    if sla.id is None:
        return "Missing target ID", None
    targets = (
        index.sla_targets_by_parent_and_id.get((id(health_checks[0]), sla.id), ())
        if index is not None
        else [item for item in health_checks[0].sla if item.id == sla.id]
    )
    if not targets:
        return "Missing target", None
    if len(targets) > 1:
        return "Ambiguous target", None
    return "Resolved", targets[0]

def resolve_administrator_remote_groups(
    config: FortiGateConfig,
    index: ReferenceIndex,
) -> dict[tuple[str, str], AdministratorRemoteGroupResolution]:
    """Resolve configured administrator groups using explicit CLI scope only."""
    result: dict[tuple[str, str], AdministratorRemoteGroupResolution] = {}
    group_objects = index.objects.get(ReferenceKind.USER_GROUP, {})
    for administrator in config.system.administrators:
        scope = administrator.cli_vdom if administrator.cli_vdom is not None else "global"
        key = (scope, administrator.name)
        if not administrator.remote_group:
            result[key] = AdministratorRemoteGroupResolution("not_configured")
            continue

        if administrator.cli_vdom is not None:
            search_vdoms = (administrator.cli_vdom,)
        else:
            assigned = tuple(dict.fromkeys(
                vdom for vdom in administrator.vdoms
                if vdom and vdom.strip().lower() not in {"all", "none"}
            ))
            if not assigned:
                result[key] = AdministratorRemoteGroupResolution("scope_unverified")
                continue
            search_vdoms = assigned

        candidates = [
            (vdom, group_objects[(vdom, administrator.remote_group)])
            for vdom in search_vdoms
            if (vdom, administrator.remote_group) in group_objects
        ]
        duplicates = {
            (duplicate_vdom, duplicate_name)
            for duplicate_kind, duplicate_vdom, duplicate_name in index.duplicate_keys
            if duplicate_kind is ReferenceKind.USER_GROUP
        }
        for vdom, _ in candidates:
            if (vdom, administrator.remote_group) in duplicates:
                candidates.extend(
                    (vdom, group)
                    for group in config.identity.user_groups
                    if group.vdom == vdom and group.name == administrator.remote_group
                    and all(candidate is not group for _, candidate in candidates)
                )

        if not candidates:
            result[key] = AdministratorRemoteGroupResolution("missing")
            continue
        if len(candidates) != 1:
            result[key] = AdministratorRemoteGroupResolution("ambiguous")
            continue

        vdom, group = candidates[0]
        matches = tuple(
            RemoteGroupMatch(
                server_name=match.server_name,
                group_name=match.group_name,
                is_ldap=bool(
                    match.server_name
                    and index.get(
                        ReferenceKind.LDAP_SERVER,
                        vdom=vdom,
                        name=match.server_name,
                    ) is not None
                ),
            )
            for match in group.matches
        )
        result[key] = AdministratorRemoteGroupResolution(
            "resolved",
            resolved_name=group.name,
            resolved_vdom=vdom,
            matches=matches,
            ldap_matches=tuple(match for match in matches if match.is_ldap),
        )
    return result

def resolve_internet_service_name(index: ReferenceIndex, *, vdom: str, name: str) -> tuple[str, Any | None]:
    status, target = index.lookup(ReferenceKind.INTERNET_SERVICE_NAME, scope=source_scope("vdom", vdom), name=name)
    if status == "Ambiguous":
        return status, None
    if target is None:
        return "Unavailable", None
    if target.internet_service_id is None:
        return "Invalid ID", target
    return "Resolved", target


def resolve_scoped_reference(
    index: ReferenceIndex, *, kind: ReferenceKind, vdom: str, name: str | None
) -> tuple[str, Any | None]:
    if not name:
        return "Not configured", None
    if vdom is None:
        return "Scope unverified", None
    if (kind, vdom, name) in index.duplicate_keys:
        return "Ambiguous", None
    target = index.get(kind, vdom=vdom, name=name)
    return ("Resolved", target) if target is not None else ("Missing", None)

def resolve_auth_schemes(index: ReferenceIndex, rule) -> dict[str, str]:
    return {
        field: resolve_scoped_reference(
            index, kind=ReferenceKind.AUTH_SCHEME, vdom=rule.vdom, name=getattr(rule, field),
        )[0]
        for field in ("active_auth_method", "sso_auth_method") if getattr(rule, field)
    }

def resolve_switch_8021x_refs(index: ReferenceIndex, policy) -> dict[str, Any]:
    if policy.vdom is None:
        return {"user_groups": {name: "Scope not established" for name in policy.user_group},
                "vlans": {name: "Scope not established" for name in (policy.guest_vlan, policy.auth_fail_vlan, policy.authserver_timeout_vlan) if name}}
    def resolve(kind, name):
        status, target = resolve_scoped_reference(index, kind=kind, vdom=policy.vdom, name=name)
        if status == "Missing":
            return "Missing from source (backup may be incomplete)"
        if kind == ReferenceKind.INTERFACE and status == "Resolved" and not (getattr(target, "vlanid", None) is not None or getattr(target, "type", None) == "vlan"):
            return "Target type not verified"
        return status
    return {"user_groups": {name: resolve(ReferenceKind.USER_GROUP, name) for name in policy.user_group},
            "vlans": {name: resolve(ReferenceKind.INTERFACE, name) for name in (policy.guest_vlan, policy.auth_fail_vlan, policy.authserver_timeout_vlan) if name}}

def resolve_proxy_address_refs(index: ReferenceIndex, policy) -> dict[str, Any]:
    def resolve(name, kinds):
        if policy.vdom is None:
            return "Scope not established"
        results = [resolve_scoped_reference(index, kind=kind, vdom=policy.vdom, name=name)[0] for kind in kinds]
        if "Ambiguous" in results or results.count("Resolved") > 1:
            return "Ambiguous"
        if "Resolved" in results or index.resolve_any(vdom=policy.vdom, name=name, kinds=kinds):
            return "Resolved"
        return "Missing from source (backup may be incomplete)"
    src_kinds = (ReferenceKind.ADDRESS, ReferenceKind.ADDRESS_GROUP, ReferenceKind.PROXY_ADDRESS)
    dst_kinds = (*src_kinds, ReferenceKind.VIP, ReferenceKind.VIP_GROUP)
    return {"srcaddr": {name: resolve(name, src_kinds) for name in policy.srcaddr},
            "dstaddr": {name: resolve(name, dst_kinds) for name in policy.dstaddr}}

def index_dns_domain_filter_tables(config: FortiGateConfig) -> dict[tuple[str, int | None], list[Any]]:
    tables: dict[tuple[str, int | None], list[Any]] = {}
    for item in config.security.dns_domain_filter_tables:
        scope = reference_scope_for(item)
        if scope.kind == "vdom":
            tables.setdefault((scope.vdom, item.id), []).append(item)
    return tables

def resolve_dns_domain_filter_table(
    config: FortiGateConfig, *, vdom: str, table_id: int | None,
    tables: dict[tuple[str, int | None], list[Any]] | None = None,
) -> tuple[str, Any | None]:
    if table_id is None:
        return "Not configured", None
    if tables is None:
        tables = index_dns_domain_filter_tables(config)
    if vdom is None:
        return "Scope unverified", None
    matches = tables.get((vdom, table_id), ())
    if not matches:
        return "Missing", None
    if len(matches) > 1:
        return "Ambiguous", None
    return "Resolved", matches[0]
