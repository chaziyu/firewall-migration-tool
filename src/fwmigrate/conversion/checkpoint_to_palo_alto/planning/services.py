"""Check Point R81 TCP/UDP services and service-groups to PAN-OS 11.1."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..models import CPPANPlanItem
from .naming import DeterministicNamingRegistry, item_key
from .objects import ref_uid_name
from ...checkpoint_source_scope import ScopedCheckPointConfig
from ...checkpoint_static_match import ambiguous_names, resolve_index, normalize_ports


_PREDEFINED_SERVICES: dict[str, tuple[str, str]] = {
    "http": ("tcp", "80"),
    "https": ("tcp", "443"),
    "ssh": ("tcp", "22"),
    "telnet": ("tcp", "23"),
    "smtp": ("tcp", "25"),
    "domain-udp": ("udp", "53"),
    "domain-tcp": ("tcp", "53"),
    "ftp": ("tcp", "21"),
    "ntp": ("udp", "123"),
    "snmp": ("udp", "161"),
    "snmp-read": ("udp", "161"),
    "ldap": ("tcp", "389"),
    "ldaps": ("tcp", "636"),
    "rdp": ("tcp", "3389"),
    "syslog": ("udp", "514"),
    "pop-3": ("tcp", "110"),
    "imap": ("tcp", "143"),
    "bgp": ("tcp", "179"),
}


@dataclass
class ServicePlanResult:
    items: list[CPPANPlanItem] = field(default_factory=list)
    by_uid: dict[str, CPPANPlanItem] = field(default_factory=dict)
    by_name: dict[str, CPPANPlanItem] = field(default_factory=dict)
    ambiguous_names: set[str] = field(default_factory=set)

    def register(self, row: CPPANPlanItem, uid: str | None, name: str) -> None:
        self.items.append(row)
        if uid:
            self.by_uid[uid] = row
        if name.casefold() not in self.ambiguous_names:
            self.by_name[name.casefold()] = row


def _normalize_port(raw_port: Any) -> str | None:
    return normalize_ports(raw_port)


def _extract_service(obj: Any) -> tuple[str | None, str | None, str | None]:
    otype = (getattr(obj, "object_type", None) or getattr(obj, "type", None) or "").strip().lower()
    if getattr(obj, "source_port", None) is not None and normalize_ports(obj.source_port) is None:
        return None, None, "SERVICE_SOURCE_PORT_UNSUPPORTED"
    if getattr(obj, "match", None) or getattr(obj, "session_timeout", None) is not None or getattr(obj, "members", None):
        return None, None, "SERVICE_MATCH_OR_TIMEOUT_UNSUPPORTED"
    if otype not in {"", "service-tcp", "service-udp"}:
        return None, None, "SERVICE_PROTOCOL_UNSUPPORTED"

    raw = getattr(obj, "raw_extra", {}) or {}
    if any(raw.get(key) not in (None, False, "", "none") for key in ("protocol-signature", "protocol-type", "match", "match-for-any", "use-default-session-timeout", "aggressive-aging-enable")):
        return None, None, "SERVICE_INSPECTION_OR_BEHAVIOR_UNSUPPORTED"
    proto: str | None = None
    cmd = (getattr(obj, "command", None) or "").strip().lower()
    if otype == "service-tcp" or (not otype and cmd == "show-services-tcp"):
        proto = "tcp"
    elif otype == "service-udp" or (not otype and cmd == "show-services-udp"):
        proto = "udp"
    elif getattr(obj, "protocol", None):
        p = str(obj.protocol).strip().lower()
        if p in {"tcp", "udp"}:
            proto = p

    if proto is None:
        return None, None, "SERVICE_PROTOCOL_UNSUPPORTED"

    declared = getattr(obj, "protocol", None)
    declared_ip = getattr(obj, "ip_protocol", None)
    expected_ip = "6" if proto == "tcp" else "17"
    if (declared is not None and str(declared).strip().lower() not in {proto, expected_ip}
            or declared_ip is not None and str(declared_ip) != expected_ip
            or getattr(obj, "icmp_type", None) is not None or getattr(obj, "icmp_code", None) is not None):
        return None, None, "SERVICE_PROTOCOL_CONFLICT"
    port_val = _normalize_port(getattr(obj, "port", None))
    if not port_val:
        return None, None, "SERVICE_PORT_UNSUPPORTED"
    return proto, port_val, None


def plan_services(
    scoped: ScopedCheckPointConfig,
    naming: DeterministicNamingRegistry,
    target_vsys: str,
) -> ServicePlanResult:
    result = ServicePlanResult(ambiguous_names=ambiguous_names((*scoped.services, *scoped.service_groups)))
    scope_label = scoped.scope_label
    order_counter = 0

    for obj in sorted(scoped.services, key=lambda s: getattr(s, "name", "") or ""):
        name = getattr(obj, "name", None) or "(unnamed)"
        uid = getattr(obj, "uid", None)
        key = item_key(scope_label, "service", uid or name)
        target_name = naming.allocate("service", uid or f"svc:{name}", name, fallback="svc")
        proto, port_val, err = _extract_service(obj)
        blockers = [err] if err else []
        set_paths: tuple[tuple[str, ...], ...] = ()
        settings: tuple[tuple[str, Any], ...] = ()
        if proto and port_val:
            paths = [("service", target_name, "protocol", proto, "port", port_val)]
            if getattr(obj, "comments", None):
                paths.append(("service", target_name, "description", str(obj.comments)[:255]))
            set_paths = tuple(paths)
            settings = (("protocol", proto), ("port", port_val))
            if getattr(obj, "source_port", None) is not None:
                source_ports = normalize_ports(obj.source_port)
                set_paths += (("service", target_name, "protocol", proto, "source-port", source_ports),)
                settings += (("source-port", source_ports),)
        row = CPPANPlanItem(
            key=key,
            family="service",
            section="service",
            source_scope=scope_label,
            source_name=name,
            target_name=target_name,
            target_vsys=target_vsys,
            set_paths=set_paths,
            settings=settings,
            blockers=tuple(blockers),
            source_order=order_counter,
            source_path=f"service/{name}",
            source_kind="CPService",
        )
        result.register(row, uid, name)
        order_counter += 1

    # Service groups
    by_uid_raw = {getattr(g, "uid", None): g for g in scoped.service_groups if getattr(g, "uid", None)}
    by_name_raw = {(getattr(g, "name", "") or "").casefold(): g for g in scoped.service_groups if getattr(g, "name", None) and g.name.casefold() not in result.ambiguous_names}
    visiting: set[str] = set()

    def _resolve_group(grp: Any) -> CPPANPlanItem:
        name = getattr(grp, "name", None) or "(unnamed)"
        uid = getattr(grp, "uid", None)
        id_token = uid or name.casefold()
        existing = resolve_index(result, uid, name)
        if existing is not None:
            return existing

        key = item_key(scope_label, "service_group", uid or name)
        target_name = naming.allocate("service_group", uid or f"svcgrp:{name}", name, fallback="svcgrp")
        if id_token in visiting or len(visiting) >= 64:
            row = CPPANPlanItem(
                key=key,
                family="service_group",
                section="service-group",
                source_scope=scope_label,
                source_name=name,
                target_name=target_name,
                target_vsys=target_vsys,
                blockers=("GROUP_DEPENDENCY_CYCLE",),
                source_order=order_counter,
                source_path=f"service-group/{name}",
                source_kind="CPServiceGroup",
            )
            return row

        visiting.add(id_token)
        deps: list[str] = []
        member_names: list[str] = []
        blockers: list[str] = []
        members = list(getattr(grp, "members", ()) or ())
        if not members:
            blockers.append("GROUP_EMPTY_UNSUPPORTED")

        for m in members:
            m_uid, m_name = ref_uid_name(m)
            dep_item = resolve_index(result, m_uid, m_name)
            if dep_item is None and not m_uid and m_name and m_name.casefold() not in result.ambiguous_names and m_name.casefold() not in by_name_raw and m_name.casefold() in _PREDEFINED_SERVICES:
                dep_item = ensure_predefined_service(
                    result, naming, scope_label=scope_label, target_vsys=target_vsys, name=m_name.casefold()
                )
            if dep_item is None:
                nested_raw = by_uid_raw.get(m_uid) if m_uid else (
                    by_uid_raw.get(m_name) or by_name_raw.get(m_name.casefold()) if m_name and m_name.casefold() not in result.ambiguous_names else None
                )
                if nested_raw is not None:
                    dep_item = _resolve_group(nested_raw)
            if dep_item is None:
                blockers.append("GROUP_MEMBER_UNRESOLVED")
            elif dep_item.blockers:
                blockers.append("GROUP_MEMBER_BLOCKED")
            else:
                deps.append(dep_item.key)
                member_names.append(dep_item.target_name)

        visiting.discard(id_token)
        paths = [("service-group", target_name, "members", m) for m in dict.fromkeys(member_names)]
        row = CPPANPlanItem(
            key=key,
            family="service_group",
            section="service-group",
            source_scope=scope_label,
            source_name=name,
            target_name=target_name,
            target_vsys=target_vsys,
            set_paths=tuple(paths),
            settings=(("members", tuple(dict.fromkeys(member_names))),),
            dependencies=tuple(dict.fromkeys(deps)),
            blockers=tuple(dict.fromkeys(blockers)),
            source_order=order_counter,
            source_path=f"service-group/{name}",
            source_kind="CPServiceGroup",
        )
        result.register(row, uid, name)
        return row

    for grp in sorted(scoped.service_groups, key=lambda g: getattr(g, "name", "") or ""):
        _resolve_group(grp)
        order_counter += 1

    return result


def ensure_predefined_service(
    services: ServicePlanResult,
    naming: DeterministicNamingRegistry,
    *,
    scope_label: str,
    target_vsys: str,
    name: str,
) -> CPPANPlanItem | None:
    lower = name.casefold()
    if lower in services.ambiguous_names:
        return None
    existing = services.by_name.get(lower)
    if existing is not None:
        return existing
    spec = _PREDEFINED_SERVICES.get(lower)
    if spec is None:
        return None
    proto, port_val = spec
    key = item_key(scope_label, "service", f"predef:{lower}")
    target_name = naming.allocate("service", f"predef:{lower}", f"cp_{lower}", fallback="svc")
    row = CPPANPlanItem(
        key=key,
        family="service",
        section="service",
        source_scope=scope_label,
        source_name=name,
        target_name=target_name,
        target_vsys=target_vsys,
        set_paths=(("service", target_name, "protocol", proto, "port", port_val),),
        settings=(("protocol", proto), ("port", port_val)),
        source_order=10000 + len(services.items),
        source_path=f"predefined-service/{lower}",
        source_kind="PredefinedCPService",
    )
    services.register(row, None, name)
    return row
