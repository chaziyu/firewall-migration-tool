"""Cisco ASA service objects, service groups, and ACL port specs for Cisco FMC."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..models import ASAFtdPlanItem
from .naming import DeterministicNamingRegistry, item_key, sanitize_fmc_name
from .objects import binding, fmc_operation
from .source_scope import ScopedASAConfig


ASA_NAMED_PORTS: dict[str, int] = {
    "aol": 5190,
    "bgp": 179,
    "biff": 512,
    "bootpc": 68,
    "bootps": 67,
    "chargen": 19,
    "cifs": 445,
    "citrix-ica": 1494,
    "cmd": 514,
    "ctiqbe": 2748,
    "daytime": 13,
    "discard": 9,
    "dnsix": 195,
    "domain": 53,
    "echo": 7,
    "exec": 512,
    "finger": 79,
    "ftp": 21,
    "ftp-data": 20,
    "gopher": 70,
    "h323": 1720,
    "hostname": 101,
    "http": 80,
    "https": 443,
    "ident": 113,
    "imap4": 143,
    "irc": 194,
    "isakmp": 500,
    "kerberos": 88,
    "klogin": 543,
    "kshell": 544,
    "ldap": 389,
    "ldaps": 636,
    "login": 513,
    "lotusnotes": 1352,
    "lpd": 515,
    "mobile-ip": 434,
    "nameserver": 42,
    "netbios-dgm": 138,
    "netbios-ns": 137,
    "netbios-ssn": 139,
    "nfs": 2049,
    "nntp": 119,
    "ntp": 123,
    "pcanywhere-data": 5631,
    "pcanywhere-status": 5632,
    "pim-auto-rp": 496,
    "pop2": 109,
    "pop3": 110,
    "pptp": 1723,
    "radius": 1645,
    "radius-acct": 1646,
    "rdp": 3389,
    "rip": 520,
    "rsh": 514,
    "rtsp": 554,
    "secureid-udp": 5510,
    "sip": 5060,
    "smtp": 25,
    "snmp": 161,
    "snmptrap": 162,
    "sqlnet": 1521,
    "ssh": 22,
    "sunrpc": 111,
    "syslog": 514,
    "tacacs": 49,
    "talk": 517,
    "telnet": 23,
    "tftp": 69,
    "time": 37,
    "uucp": 540,
    "whois": 43,
    "www": 80,
    "xdmcp": 177,
}


def resolve_port_number(token: str) -> int | None:
    cleaned = str(token or "").strip().lower()
    if cleaned.isdigit():
        num = int(cleaned)
        return num if 0 <= num <= 65535 else None
    return ASA_NAMED_PORTS.get(cleaned)


def _port_spec_to_fmc_strings(spec: Any) -> tuple[tuple[str, ...], str | None]:
    if spec is None:
        return ("1-65535",), None
    op = (getattr(spec, "operator", None) or "").strip().lower()
    vals = list(getattr(spec, "values", ()) or ())
    if op == "eq" and len(vals) == 1:
        p = resolve_port_number(vals[0])
        if p is None or p == 0:
            return (), "SERVICE_PORTS_INVALID"
        return (str(p),), None
    if op == "range" and len(vals) == 2:
        low, high = resolve_port_number(vals[0]), resolve_port_number(vals[1])
        if low is None or high is None or low > high or low < 1:
            return (), "SERVICE_PORTS_INVALID"
        return (str(low) if low == high else f"{low}-{high}",), None
    if op == "gt" and len(vals) == 1:
        p = resolve_port_number(vals[0])
        if p is None or p >= 65535:
            return (), "SERVICE_PORTS_INVALID"
        return (f"{p + 1}-65535",), None
    if op == "lt" and len(vals) == 1:
        p = resolve_port_number(vals[0])
        if p is None or p <= 1:
            return (), "SERVICE_PORTS_INVALID"
        return (f"1-{p - 1}",), None
    if op == "neq" and len(vals) == 1:
        p = resolve_port_number(vals[0])
        if p is None or p == 0:
            return (), "SERVICE_PORTS_INVALID"
        out: list[str] = []
        if p > 1:
            out.append(f"1-{p - 1}" if p - 1 > 1 else "1")
        if p < 65535:
            out.append(f"{p + 1}-65535" if p + 1 < 65535 else "65535")
        return tuple(out), None
    return (), "SERVICE_PORT_OPERATOR_UNSUPPORTED"


def _extract_tcp_udp_terms(port_entry: Any, default_proto: str | None = None) -> tuple[list[tuple[str, str]], str | None]:
    """Return list of (FMC_PROTO, port_str) or blocker error."""
    raw_proto = (getattr(port_entry, "protocol", None) or default_proto or "").strip().lower()
    if raw_proto == "tcp":
        protos = ["TCP"]
    elif raw_proto == "udp":
        protos = ["UDP"]
    elif raw_proto == "tcp-udp":
        protos = ["TCP", "UDP"]
    else:
        return [], "SERVICE_PROTOCOL_UNSUPPORTED"

    if getattr(port_entry, "source", None) is not None:
        return [], "SERVICE_SOURCE_PORT_UNSUPPORTED"

    dst_ports, err = _port_spec_to_fmc_strings(getattr(port_entry, "destination", None))
    if err:
        return [], err

    return [(proto, port_str) for proto in protos for port_str in dst_ports], None


@dataclass
class ServicePlanResult:
    items: list[ASAFtdPlanItem] = field(default_factory=list)
    by_source_key: dict[tuple[str, str], ASAFtdPlanItem] = field(default_factory=dict)
    inline_port_cache: dict[tuple[str, str], ASAFtdPlanItem] = field(default_factory=dict)

    def add_item(self, kind: str, source_name: str, row: ASAFtdPlanItem) -> None:
        self.items.append(row)
        self.by_source_key[(kind, source_name)] = row


def _ensure_inline_port_object(
    result: ServicePlanResult,
    naming: DeterministicNamingRegistry,
    *,
    scope_label: str,
    domain_id: str,
    protocol: str,
    port_str: str,
) -> ASAFtdPlanItem:
    cache_key = (protocol, port_str)
    if cache_key in result.inline_port_cache:
        return result.inline_port_cache[cache_key]

    raw_name = f"asa_{protocol.lower()}_{port_str.replace('-', '_')}"
    key = item_key(scope_label, "service", f"inline:{protocol}:{port_str}")
    target_name = naming.allocate("service", f"inline:{protocol}:{port_str}", raw_name, fallback="svc")
    path = f"/api/fmc_config/v1/domain/{domain_id}/object/protocolportobjects"
    body = {"name": target_name, "protocol": protocol, "port": port_str, "type": "ProtocolPortObject"}
    row = ASAFtdPlanItem(
        key=key,
        family="service",
        source_scope=scope_label,
        source_name=raw_name,
        target_name=target_name,
        settings=(fmc_operation(key, path, body, "ProtocolPortObject"), ("fmc_type", "ProtocolPortObject")),
        dependencies=(),
        blockers=(),
        source_order=10000 + len(result.items),
        source_path=f"inline-service/{protocol}/{port_str}",
        source_kind="InlinePortObject",
    )
    result.items.append(row)
    result.inline_port_cache[cache_key] = row
    return row


def plan_services(
    scoped: ScopedASAConfig,
    naming: DeterministicNamingRegistry,
    domain_id: str,
) -> ServicePlanResult:
    result = ServicePlanResult()
    scope_label = scoped.scope_label

    # 1. Named ASA service objects
    for order, svc in enumerate(
        sorted(scoped.service_objects, key=lambda s: (getattr(s, "source_order", None) or 0, getattr(s, "name", "") or ""))
    ):
        name = svc.name or "(unnamed)"
        ports = list(getattr(svc, "ports", ()) or ())
        terms: list[tuple[str, str]] = []
        blockers: list[str] = []

        if not ports:
            blockers.append("SERVICE_EMPTY_UNSUPPORTED")
        for entry in ports:
            entry_terms, err = _extract_tcp_udp_terms(entry)
            if err:
                blockers.append(err)
            else:
                terms.extend(entry_terms)

        terms = list(dict.fromkeys(terms))
        if not blockers and len(terms) == 1:
            proto, port_str = terms[0]
            key = item_key(scope_label, "service", name)
            target_name = naming.allocate("service", f"service_object:{name}", name, fallback="svc")
            path = f"/api/fmc_config/v1/domain/{domain_id}/object/protocolportobjects"
            body: dict[str, Any] = {
                "name": target_name,
                "protocol": proto,
                "port": port_str,
                "type": "ProtocolPortObject",
            }
            if getattr(svc, "description", None):
                body["description"] = str(svc.description)[:255]
            row = ASAFtdPlanItem(
                key=key,
                family="service",
                source_scope=scope_label,
                source_name=name,
                target_name=target_name,
                settings=(fmc_operation(key, path, body, "ProtocolPortObject"), ("fmc_type", "ProtocolPortObject")),
                dependencies=(),
                blockers=(),
                source_order=order,
                source_path=f"object service {name}",
                source_kind="CiscoServiceObject",
            )
            result.add_item("service_object", name, row)
        elif not blockers and len(terms) > 1:
            # Multi-term ASA service object (e.g. tcp-udp or neq) -> PortObjectGroup + leaves
            leaves: list[ASAFtdPlanItem] = []
            for idx, (proto, port_str) in enumerate(terms):
                leaf_id = f"{name}__leaf_{idx}"
                leaf_key = item_key(scope_label, "service", leaf_id)
                leaf_raw = f"{name}_{proto.lower()}_{sanitize_fmc_name(port_str)}"
                leaf_target = naming.allocate("service", leaf_id, leaf_raw, fallback="svc_leaf")
                leaf_path = f"/api/fmc_config/v1/domain/{domain_id}/object/protocolportobjects"
                leaf_body = {"name": leaf_target, "protocol": proto, "port": port_str, "type": "ProtocolPortObject"}
                leaf = ASAFtdPlanItem(
                    key=leaf_key,
                    family="service",
                    source_scope=scope_label,
                    source_name=leaf_raw,
                    target_name=leaf_target,
                    settings=(
                        fmc_operation(leaf_key, leaf_path, leaf_body, "ProtocolPortObject"),
                        ("fmc_type", "ProtocolPortObject"),
                    ),
                    dependencies=(),
                    blockers=(),
                    source_order=order,
                    source_path=f"object service {name}",
                    source_kind="CiscoServiceObject",
                )
                result.items.append(leaf)
                leaves.append(leaf)
            grp_key = item_key(scope_label, "service_group", f"svcobj:{name}")
            grp_target = naming.allocate("service_group", f"service_object:{name}", name, fallback="svc_grp")
            grp_path = f"/api/fmc_config/v1/domain/{domain_id}/object/portobjectgroups"
            grp_body = {
                "name": grp_target,
                "objects": [binding(leaf.key, "ProtocolPortObject") for leaf in leaves],
                "type": "PortObjectGroup",
            }
            grp_row = ASAFtdPlanItem(
                key=grp_key,
                family="service_group",
                source_scope=scope_label,
                source_name=name,
                target_name=grp_target,
                settings=(fmc_operation(grp_key, grp_path, grp_body, "PortObjectGroup"), ("fmc_type", "PortObjectGroup")),
                dependencies=tuple(leaf.key for leaf in leaves),
                blockers=(),
                source_order=order,
                source_path=f"object service {name}",
                source_kind="CiscoServiceObject",
            )
            result.add_item("service_object", name, grp_row)
        else:
            key = item_key(scope_label, "service", name)
            target_name = naming.allocate("service", f"service_object:{name}", name, fallback="svc")
            row = ASAFtdPlanItem(
                key=key,
                family="service",
                source_scope=scope_label,
                source_name=name,
                target_name=target_name,
                dependencies=(),
                blockers=tuple(dict.fromkeys(blockers or ["SERVICE_UNSUPPORTED"])),
                source_order=order,
                source_path=f"object service {name}",
                source_kind="CiscoServiceObject",
            )
            result.add_item("service_object", name, row)

    # 2. ASA service groups
    raw_groups = {grp.name: grp for grp in scoped.service_groups}
    group_orders = {grp.name: idx for idx, grp in enumerate(sorted(scoped.service_groups, key=lambda g: g.name))}
    visiting: set[str] = set()

    def _resolve_service_group(name: str) -> ASAFtdPlanItem:
        existing = result.by_source_key.get(("service_group", name))
        if existing is not None:
            return existing

        grp = raw_groups[name]
        key = item_key(scope_label, "service_group", name)
        target_name = naming.allocate("service_group", f"service_group:{name}", name, fallback="svc_grp")
        order = group_orders.get(name, 0)

        if name in visiting:
            row = ASAFtdPlanItem(
                key=key,
                family="service_group",
                source_scope=scope_label,
                source_name=name,
                target_name=target_name,
                dependencies=(),
                blockers=("GROUP_DEPENDENCY_CYCLE",),
                source_order=order,
                source_path=f"object-group service {name}",
                source_kind="CiscoServiceGroup",
            )
            result.add_item("service_group", name, row)
            return row

        visiting.add(name)
        deps: list[str] = []
        member_bindings: list[dict[str, Any]] = []
        blockers: list[str] = []

        entries = list(getattr(grp, "member_entries", ()) or ())
        if not entries and getattr(grp, "service_objects", ()):
            for svc_port in grp.service_objects:
                terms, err = _extract_tcp_udp_terms(svc_port, getattr(grp, "protocol", None))
                if err:
                    blockers.append(err)
                else:
                    for proto, port_str in terms:
                        leaf = _ensure_inline_port_object(
                            result, naming, scope_label=scope_label, domain_id=domain_id, protocol=proto, port_str=port_str
                        )
                        deps.append(leaf.key)
                        member_bindings.append(binding(leaf.key, "ProtocolPortObject"))
        elif not entries:
            blockers.append("GROUP_EMPTY_UNSUPPORTED")

        for idx, entry in enumerate(entries):
            mtype = entry.get("type") if isinstance(entry, dict) else getattr(entry, "type", "")
            mval = str(entry.get("value") if isinstance(entry, dict) else getattr(entry, "value", "") or "")

            if mtype == "service_object":
                dep = result.by_source_key.get(("service_object", mval))
                if dep is None:
                    blockers.append("GROUP_MEMBER_UNRESOLVED_OR_AMBIGUOUS")
                else:
                    deps.append(dep.key)
                    dep_type = dict(dep.settings).get("fmc_type", "ProtocolPortObject")
                    member_bindings.append(binding(dep.key, dep_type))
            elif mtype == "service_group":
                if mval not in raw_groups:
                    blockers.append("GROUP_MEMBER_UNRESOLVED_OR_AMBIGUOUS")
                elif mval in visiting or mval == name:
                    blockers.append("GROUP_DEPENDENCY_CYCLE")
                else:
                    nested = _resolve_service_group(mval)
                    deps.append(nested.key)
                    member_bindings.append(binding(nested.key, "PortObjectGroup"))
            elif mtype in {"inline_service", "port_object"}:
                terms, err = _extract_tcp_udp_terms(entry, getattr(grp, "protocol", None))
                if err or not terms:
                    blockers.append(err or "SERVICE_PROTOCOL_UNSUPPORTED")
                else:
                    for proto, port_str in terms:
                        leaf = _ensure_inline_port_object(
                            result, naming, scope_label=scope_label, domain_id=domain_id, protocol=proto, port_str=port_str
                        )
                        deps.append(leaf.key)
                        member_bindings.append(binding(leaf.key, "ProtocolPortObject"))
            else:
                blockers.append("GROUP_MEMBER_UNSUPPORTED")

        visiting.discard(name)

        path = f"/api/fmc_config/v1/domain/{domain_id}/object/portobjectgroups"
        body: dict[str, Any] = {"name": target_name, "objects": member_bindings, "type": "PortObjectGroup"}
        if getattr(grp, "description", None):
            body["description"] = str(grp.description)[:255]

        row = ASAFtdPlanItem(
            key=key,
            family="service_group",
            source_scope=scope_label,
            source_name=name,
            target_name=target_name,
            settings=(fmc_operation(key, path, body, "PortObjectGroup"), ("fmc_type", "PortObjectGroup")),
            dependencies=tuple(dict.fromkeys(deps)),
            blockers=tuple(dict.fromkeys(blockers)),
            source_order=order,
            source_path=f"object-group service {name}",
            source_kind="CiscoServiceGroup",
        )
        result.add_item("service_group", name, row)
        return row

    for grp in sorted(scoped.service_groups, key=lambda g: g.name):
        _resolve_service_group(grp.name)

    # 3. Unsupported protocol-groups / icmp-type-groups / network-service-objects (fail-closed)
    for grp in sorted(scoped.protocol_groups, key=lambda g: g.name):
        name = grp.name or "(unnamed)"
        key = item_key(scope_label, "service", f"proto_grp:{name}")
        row = ASAFtdPlanItem(
            key=key,
            family="service",
            source_scope=scope_label,
            source_name=name,
            target_name=naming.allocate("service", f"proto_grp:{name}", name, fallback="proto_grp"),
            blockers=("PROTOCOL_GROUP_UNSUPPORTED",),
            source_path=f"object-group protocol {name}",
            source_kind="CiscoNamedGroup",
        )
        result.add_item("protocol_group", name, row)

    for grp in sorted(scoped.icmp_type_groups, key=lambda g: g.name):
        name = grp.name or "(unnamed)"
        key = item_key(scope_label, "service", f"icmp_grp:{name}")
        row = ASAFtdPlanItem(
            key=key,
            family="service",
            source_scope=scope_label,
            source_name=name,
            target_name=naming.allocate("service", f"icmp_grp:{name}", name, fallback="icmp_grp"),
            blockers=("ICMP_TYPE_GROUP_UNSUPPORTED",),
            source_path=f"object-group icmp-type {name}",
            source_kind="CiscoNamedGroup",
        )
        result.add_item("icmp_type_group", name, row)

    return result


def resolve_acl_service_to_fmc(
    ace: Any,
    services: ServicePlanResult,
    naming: DeterministicNamingRegistry,
    *,
    scope_label: str,
    domain_id: str,
) -> tuple[dict[str, Any] | None, tuple[str, ...], str | None]:
    """Resolve an ASA ACE protocol/service/port clause into FMC destinationPorts payload."""
    if getattr(ace, "source_port", None) is not None:
        return None, (), "ACL_SOURCE_PORT_UNSUPPORTED"

    proto = (getattr(ace, "protocol", None) or "").strip().lower()
    proto_obj = getattr(ace, "protocol_object", None)
    proto_ref_type = (getattr(ace, "protocol_reference_type", None) or "").strip().lower()
    dst_port = getattr(ace, "destination_port", None)

    if proto in {"ip", "ipinip"} and not proto_obj and dst_port is None:
        return None, (), None

    if proto_obj:
        if proto_ref_type == "object":
            item = services.by_source_key.get(("service_object", proto_obj))
        elif proto_ref_type == "object-group":
            item = (
                services.by_source_key.get(("service_group", proto_obj))
                or services.by_source_key.get(("service_object", proto_obj))
            )
        else:
            item = None
        if item is None or item.blockers:
            return None, (), "ACL_SERVICE_UNRESOLVED_OR_UNSUPPORTED"
        fmc_type = dict(item.settings).get("fmc_type", "ProtocolPortObject")
        return {"objects": [binding(item.key, fmc_type)]}, (item.key,), None

    if proto in {"tcp", "udp"}:
        fmc_proto = proto.upper()
        if dst_port is None:
            leaf = _ensure_inline_port_object(
                services, naming, scope_label=scope_label, domain_id=domain_id, protocol=fmc_proto, port_str="1-65535"
            )
            return {"objects": [binding(leaf.key, "ProtocolPortObject")]}, (leaf.key,), None

        op = (getattr(dst_port, "operator", None) or "").strip().lower()
        if op in {"object", "object-group"}:
            ref_name = getattr(dst_port, "object_name", None) or (
                dst_port.values[0] if getattr(dst_port, "values", None) else None
            )
            if not ref_name:
                return None, (), "ACL_SERVICE_UNRESOLVED_OR_UNSUPPORTED"
            item = (
                services.by_source_key.get(("service_group", ref_name))
                or services.by_source_key.get(("service_object", ref_name))
            )
            if item is None or item.blockers:
                return None, (), "ACL_SERVICE_UNRESOLVED_OR_UNSUPPORTED"
            fmc_type = dict(item.settings).get("fmc_type", "ProtocolPortObject")
            return {"objects": [binding(item.key, fmc_type)]}, (item.key,), None

        port_strings, err = _port_spec_to_fmc_strings(dst_port)
        if err or not port_strings:
            return None, (), err or "ACL_SERVICE_UNSUPPORTED"
        leaves = [
            _ensure_inline_port_object(
                services, naming, scope_label=scope_label, domain_id=domain_id, protocol=fmc_proto, port_str=pstr
            )
            for pstr in port_strings
        ]
        return (
            {"objects": [binding(leaf.key, "ProtocolPortObject") for leaf in leaves]},
            tuple(leaf.key for leaf in leaves),
            None,
        )

    if proto in {"icmp", "icmp6"}:
        return None, (), "ACL_ICMP_PROTOCOL_UNSUPPORTED"

    return None, (), "ACL_PROTOCOL_UNSUPPORTED"
