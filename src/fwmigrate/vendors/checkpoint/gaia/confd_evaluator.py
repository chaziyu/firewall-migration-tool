"""Evaluator converting Gaia confd initial entries into GaiaEvaluation records."""

from __future__ import annotations

from typing import Any

from .command_evaluator import GaiaEvaluation
from .confd_parser import GaiaConfdDocument

_KNOWN_MODELED_ROOTS = frozenset({
    "interface",
    "routed",
    "passwd",
    "mrma",
    "machine",
    "management",
    "timezone",
    "version",
    "netaccess",
    "web",
    "httpd",
    "ssl",
    "ip",
    "expertpwd",
    "grub2pwd",
    "message",
    "pwcontrol",
    "resolv",
    "ntp",
    "hosts",
    "syslog",
    "snmp",
    "aaa",
    "aaa_tacp",
    "backup-scheduled",
    "snapshot-scheduled",
})


def _is_truthy(value: str | None) -> bool:
    if value is None:
        return True
    return value.strip().lower() in {"t", "true", "on", "yes", "1", "enabled"}


def _is_configured_secret(value: str | None) -> bool:
    if value is None:
        return False
    cleaned = value.strip()
    return bool(cleaned) and cleaned not in {"*", "!", "!!", "x", "NULL", "none"}


def _to_int(value: str | None) -> int | str | None:
    if value is None:
        return None
    stripped = value.strip()
    if stripped.lstrip("-").isdigit():
        return int(stripped)
    return stripped


def _evaluate_interfaces(doc: GaiaConfdDocument) -> list[GaiaEvaluation]:
    interfaces: dict[str, dict[str, Any]] = {}
    line_numbers: dict[str, int] = {}

    for entry in doc.entries:
        parts = entry.parts
        if parts[0] != "interface" or len(parts) < 2:
            continue
        iface = parts[1]
        data = interfaces.setdefault(iface, {})
        line_numbers.setdefault(iface, entry.line_number)

        if len(parts) == 3 and parts[2] == "state":
            data["state"] = "on" if _is_truthy(entry.value) else "off"
        elif len(parts) == 3 and parts[2] == "link_speed":
            data["link_speed"] = entry.value
        elif len(parts) == 3 and parts[2] in {"comments", "comment"}:
            data["comments"] = entry.value
        elif len(parts) == 4 and parts[2] == "ipaddr":
            if _is_truthy(entry.value):
                data.setdefault("ipv4_address", parts[3])
        elif len(parts) == 5 and parts[2] == "ipaddr" and parts[4] == "mask":
            data.setdefault("ipv4_address", parts[3])
            mask_val = _to_int(entry.value)
            if isinstance(mask_val, int):
                data["mask_length"] = mask_val
        elif len(parts) == 4 and parts[2] == "ip6addr":
            if _is_truthy(entry.value):
                data.setdefault("ipv6_address", parts[3])
        elif len(parts) == 5 and parts[2] == "ip6addr" and parts[4] == "mask":
            data.setdefault("ipv6_address", parts[3])
            mask_val = _to_int(entry.value)
            if isinstance(mask_val, int):
                data["mask_length"] = mask_val

    return [
        GaiaEvaluation(
            kind="interface",
            identity=iface,
            values=values,
            explicit_fields=set(values),
            source_line=line_numbers[iface],
        )
        for iface, values in interfaces.items()
    ]


def _evaluate_static_routes(doc: GaiaConfdDocument) -> list[GaiaEvaluation]:
    routes: dict[tuple[str, str], dict[str, Any]] = {}
    hops_map: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}
    line_numbers: dict[tuple[str, str], int] = {}

    for entry in doc.entries:
        parts = entry.parts
        if len(parts) < 5 or parts[0] != "routed" or parts[1] != "instance":
            continue
        static_kind = parts[3]
        if static_kind not in {"static", "static6"}:
            continue
        family = "ipv6" if static_kind == "static6" else "ipv4"
        kind = f"static-route-{family}"

        rest = parts[4:]
        if not rest:
            continue

        if rest[0] == "default":
            identity = "default"
            tail = rest[1:]
            route_key = (kind, identity)
            route = routes.setdefault(route_key, {"address_family": family, "default": True})
            line_numbers.setdefault(route_key, entry.line_number)
        elif rest[0] == "network" and len(rest) >= 4 and rest[2] == "masklen":
            identity = f"{rest[1]}/{rest[3]}"
            tail = rest[4:]
            route_key = (kind, identity)
            dest_field = "ipv6_destination" if family == "ipv6" else "ipv4_destination"
            route = routes.setdefault(route_key, {"address_family": family, dest_field: identity})
            line_numbers.setdefault(route_key, entry.line_number)
        else:
            continue

        if not tail:
            if entry.value in {"off", "f", "false"}:
                route["enabled"] = False
            continue

        hops = hops_map.setdefault(route_key, {})
        if tail[0] == "gateway" and len(tail) >= 3 and tail[1] == "address":
            gw = tail[2]
            hop = hops.setdefault(f"gw:{gw}", {"next_hop_type": "gateway", "gateway": gw, "enabled": True})
            if len(tail) == 3 and entry.value in {"off", "f", "false"}:
                hop["enabled"] = False
            elif len(tail) >= 4 and tail[3] == "off":
                hop["enabled"] = False
            elif len(tail) >= 4 and tail[3] in {"priority", "rank"}:
                hop[tail[3]] = _to_int(entry.value)
        elif tail[0] == "interface" and len(tail) >= 2:
            iface = tail[1]
            hop = hops.setdefault(f"if:{iface}", {"next_hop_type": "interface", "interface": iface, "enabled": True})
            if len(tail) == 2 and entry.value in {"off", "f", "false"}:
                hop["enabled"] = False
            elif len(tail) >= 3 and tail[2] in {"priority", "rank"}:
                hop[tail[2]] = _to_int(entry.value)
        elif tail[0] in {"blackhole", "reject"}:
            nh_type = tail[0]
            hops.setdefault(nh_type, {"next_hop_type": nh_type, nh_type: True, "enabled": _is_truthy(entry.value)})
        elif tail[0] == "rank":
            route["rank"] = _to_int(entry.value)
        elif tail[0] == "comment":
            route["comment"] = entry.value

    evaluations: list[GaiaEvaluation] = []
    for route_key, route in routes.items():
        hops = list(hops_map.get(route_key, {}).values())
        if hops:
            route["next_hops"] = hops
        evaluations.append(
            GaiaEvaluation(
                kind=route_key[0],
                identity=route_key[1],
                values=route,
                explicit_fields=set(route),
                source_line=line_numbers[route_key],
            )
        )
    return evaluations


def _evaluate_users_and_rba(doc: GaiaConfdDocument) -> list[GaiaEvaluation]:
    users: dict[str, dict[str, Any]] = {}
    user_lines: dict[str, int] = {}
    roles: dict[str, dict[str, Any]] = {}
    role_lines: dict[str, int] = {}
    assignments: dict[str, dict[str, Any]] = {}
    assignment_lines: dict[str, int] = {}

    for entry in doc.entries:
        parts = entry.parts
        if parts[0] == "passwd" and len(parts) >= 2:
            uname = parts[1]
            u = users.setdefault(uname, {})
            user_lines.setdefault(uname, entry.line_number)
            if len(parts) >= 3:
                attr = parts[2]
                if attr == "uid":
                    u["uid"] = _to_int(entry.value)
                elif attr == "gid":
                    u["gid"] = _to_int(entry.value)
                elif attr == "homedir":
                    u["home"] = entry.value
                elif attr == "shell":
                    u["shell"] = entry.value
                elif attr in {"realname", "gecos"}:
                    u["real_name"] = entry.value
                elif attr == "passwd" and _is_configured_secret(entry.value):
                    u["password_configured"] = True
        elif parts[0] == "mrma" and len(parts) >= 4:
            if parts[1] == "roles" and parts[2] == "role":
                rname = parts[3]
                role = roles.setdefault(rname, {})
                role_lines.setdefault(rname, entry.line_number)
                if len(parts) >= 6 and parts[4] == "rw" and parts[5] == "feature" and len(parts) >= 7:
                    if _is_truthy(entry.value):
                        role.setdefault("read_write_features", []).append(parts[6])
                elif len(parts) >= 6 and parts[4] == "ro" and parts[5] == "feature" and len(parts) >= 7:
                    if _is_truthy(entry.value):
                        role.setdefault("read_only_features", []).append(parts[6])
                elif len(parts) >= 5 and parts[4] == "all_features":
                    role["all_features"] = _is_truthy(entry.value)
            elif parts[1] == "users" and parts[2] == "user":
                uname = parts[3]
                asn = assignments.setdefault(uname, {"user": uname})
                assignment_lines.setdefault(uname, entry.line_number)
                if len(parts) >= 6 and parts[4] == "role" and len(parts) == 6:
                    if _is_truthy(entry.value):
                        asn.setdefault("roles", []).append(parts[5])
                        if uname in users:
                            users[uname].setdefault("roles", []).append(parts[5])
                elif len(parts) >= 6 and parts[4] == "access_mechanism":
                    if _is_truthy(entry.value):
                        asn.setdefault("access_mechanisms", []).append(parts[5])
                        if uname in users:
                            users[uname].setdefault("access_mechanisms", []).append(parts[5])

    out: list[GaiaEvaluation] = []
    for uname, udata in users.items():
        if uname in assignments:
            for field in ("roles", "access_mechanisms"):
                if field in assignments[uname] and field not in udata:
                    udata[field] = list(assignments[uname][field])
        out.append(GaiaEvaluation("gaia-user", uname, udata, set(udata), user_lines[uname]))
    for rname, rdata in roles.items():
        out.append(GaiaEvaluation("gaia-rba-role", rname, rdata, set(rdata), role_lines[rname]))
    for uname, adata in assignments.items():
        out.append(GaiaEvaluation("gaia-rba-user-assignment", uname, adata, set(adata), assignment_lines[uname]))
    return out


def _evaluate_inventory_sections(doc: GaiaConfdDocument) -> list[GaiaEvaluation]:
    system: dict[str, Any] = {}
    pwcontrol: dict[str, Any] = {}
    dns: dict[str, Any] = {}
    dns_resolvers: list[tuple[int, str]] = []
    ntp: dict[str, Any] = {}
    ntp_servers: dict[str, dict[str, Any]] = {}
    hosts_v4: dict[str, str] = {}
    hosts_v6: dict[str, str] = {}
    syslog: dict[str, Any] = {}
    syslog_remote: dict[str, dict[str, Any]] = {}
    snmp: dict[str, Any] = {}
    snmp_trap_receivers: list[str] = []
    snmp_ro_users: list[str] = []
    snmp_v3_users: dict[str, dict[str, Any]] = {}
    snmp_enabled_traps: list[str] = []
    aaa: dict[str, Any] = {}
    aaa_order: list[tuple[int, str]] = []
    tacacs_servers: dict[str, dict[str, Any]] = {}
    backups: dict[str, dict[str, Any]] = {}
    snapshots: dict[str, dict[str, Any]] = {}
    routed_opts: dict[str, Any] = {}
    ospf2_areas: list[str] = []
    ospf3_areas: list[str] = []
    unmodeled_counts: dict[str, int] = {}
    tls_enabled: list[str] = []
    tls_supported: list[str] = []

    for entry in doc.entries:
        parts = entry.parts
        root = parts[0]

        if root == "machine" and len(parts) >= 2 and parts[1] == "hostname":
            system["hostname"] = entry.value
        elif root == "management" and len(parts) >= 2 and parts[1] == "interface":
            system["management_interface"] = entry.value
        elif root == "timezone":
            system["timezone"] = entry.value
        elif root == "version":
            system["gaia_db_version"] = entry.value
        elif root == "netaccess" and len(parts) >= 2 and parts[1] == "telnet":
            system["telnet_enabled"] = _is_truthy(entry.value)
        elif root == "web" and len(parts) >= 2 and parts[1] == "session-timeout":
            system["web_session_timeout"] = _to_int(entry.value)
        elif root == "httpd" and len(parts) >= 2:
            if parts[1] == "port":
                system["http_port"] = _to_int(entry.value)
            elif parts[1] == "ssl_port":
                system["https_port"] = _to_int(entry.value)
            elif parts[1] == "ssl_level":
                system["http_ssl_level"] = _to_int(entry.value)
        elif root == "ssl" and len(parts) >= 4 and parts[1] == "tls":
            if parts[2] == "enabled" and _is_truthy(entry.value):
                tls_enabled.append(parts[3])
            elif parts[2] == "supported" and _is_truthy(entry.value):
                tls_supported.append(parts[3])
        elif root == "ip" and len(parts) >= 3 and parts[1] == "arp":
            if parts[2] == "cache_size":
                system["arp_cache_size"] = _to_int(entry.value)
            elif parts[2] == "validity_timeout":
                system["arp_validity_timeout"] = _to_int(entry.value)
        elif root == "expertpwd" and len(parts) >= 2 and parts[1] == "PWD":
            if _is_configured_secret(entry.value):
                system["expert_password_configured"] = True
        elif root == "grub2pwd" and len(parts) >= 2 and parts[1] == "PWD":
            if _is_configured_secret(entry.value):
                system["grub_password_configured"] = True
        elif root == "message" and len(parts) >= 3:
            if parts[1] == "banner" and parts[2] == "status":
                system["banner_configured"] = _is_truthy(entry.value)
            elif parts[1] == "motd" and parts[2] == "status":
                system["motd_configured"] = _is_truthy(entry.value)

        elif root == "pwcontrol" and len(parts) >= 2:
            pwcontrol["_".join(parts[1:])] = _is_truthy(entry.value) if entry.value in {"t", "f"} else _to_int(entry.value)

        elif root == "resolv" and len(parts) >= 2:
            if parts[1] == "mode":
                dns["mode"] = entry.value
            elif parts[1] == "resolver" and len(parts) >= 3 and entry.value:
                order = int(parts[2]) if parts[2].isdigit() else 999
                dns_resolvers.append((order, entry.value))

        elif root == "ntp" and len(parts) >= 2:
            if parts[1] == "preferred":
                ntp["preferred"] = entry.value
            elif parts[1] == "server" and len(parts) >= 3:
                srv = ntp_servers.setdefault(parts[2], {"server": parts[2]})
                if len(parts) >= 4:
                    srv[parts[3]] = _to_int(entry.value) if parts[3] == "version" else entry.value

        elif root == "hosts" and len(parts) >= 4 and parts[3] == "address" and entry.value:
            if parts[1] == "v4":
                hosts_v4[parts[2]] = entry.value
            elif parts[1] == "v6":
                hosts_v6[parts[2]] = entry.value

        elif root == "syslog" and len(parts) >= 2:
            if parts[1] == "sendaudittomgmt":
                syslog["send_audit_to_mgmt"] = _is_truthy(entry.value)
            elif parts[1] == "action" and len(parts) >= 5 and parts[2] == "remote":
                srv = syslog_remote.setdefault(parts[3], {"host": parts[3]})
                srv[parts[4]] = _to_int(entry.value) if parts[4] == "port" else entry.value

        elif root == "snmp" and len(parts) >= 2:
            if parts[1] in {"version", "mode", "syslocation"}:
                snmp[parts[1]] = entry.value
            elif parts[1] == "trapUser":
                snmp["trap_user"] = entry.value
            elif parts[1] == "trapsPollingFrequency":
                snmp["traps_polling_frequency"] = _to_int(entry.value)
            elif parts[1] == "trap_rcv" and len(parts) == 3 and _is_truthy(entry.value):
                snmp_trap_receivers.append(parts[2])
            elif parts[1] == "roUser" and len(parts) == 3 and _is_truthy(entry.value):
                snmp_ro_users.append(parts[2])
            elif parts[1] == "traps" and len(parts) == 3 and entry.value == "on":
                snmp_enabled_traps.append(parts[2])
            elif parts[1] == "v3" and len(parts) >= 5 and parts[2] == "user":
                u = snmp_v3_users.setdefault(parts[3], {"name": parts[3]})
                if parts[4] == "seclvl":
                    u["seclvl"] = entry.value
                elif parts[4] == "auth" and len(parts) >= 6:
                    if parts[5] == "proto":
                        u["auth_proto"] = entry.value
                    elif parts[5] in {"key", "unlocalized_key"} and _is_configured_secret(entry.value):
                        u["auth_key_configured"] = True
                elif parts[4] == "priv" and len(parts) >= 6:
                    if parts[5] == "proto":
                        u["priv_proto"] = entry.value
                    elif parts[5] in {"key", "unlocalized_key"} and _is_configured_secret(entry.value):
                        u["priv_key_configured"] = True

        elif root == "aaa" and len(parts) >= 3:
            if parts[1] == "auth_order" and len(parts) == 3 and entry.value and entry.value.isdigit():
                aaa_order.append((int(entry.value), parts[2]))
            elif parts[1] == "auth_profile" and "radius" in parts[2].lower():
                aaa["radius_configured"] = True
        elif root == "aaa_tacp" and len(parts) >= 5 and parts[1] == "auth_profile" and parts[3] == "tacp_srv":
            if len(parts) >= 5 and parts[4].isdigit():
                srv = tacacs_servers.setdefault(parts[4], {"id": parts[4]})
                if len(parts) >= 6:
                    if parts[5] == "host":
                        srv["host"] = entry.value
                    elif parts[5] == "timeout":
                        srv["timeout"] = _to_int(entry.value)
                    elif parts[5] == "key" and _is_configured_secret(entry.value):
                        srv["key_configured"] = True

        elif root == "backup-scheduled" and len(parts) >= 2:
            job = backups.setdefault(parts[1], {"name": parts[1]})
            if len(parts) >= 3:
                if parts[2] == "password":
                    if _is_configured_secret(entry.value):
                        job["password_configured"] = True
                elif parts[2] == "uploadPath":
                    job["upload_path"] = entry.value
                elif parts[2] in {"type", "ip", "username", "created", "update"}:
                    key_name = "updated" if parts[2] == "update" else parts[2]
                    job[key_name] = entry.value

        elif root == "snapshot-scheduled" and len(parts) >= 2:
            snap = snapshots.setdefault(parts[1], {"name": parts[1]})
            if len(parts) >= 3 and parts[2] in {"activation", "target", "description", "min_snapshots", "max_snapshots", "disk_space_in_GB"}:
                snap[parts[2].lower()] = entry.value

        elif root == "routed" and len(parts) >= 4 and parts[1] == "instance":
            if parts[3] == "ospf2" and len(parts) >= 6 and parts[4] == "area":
                if parts[5] not in ospf2_areas:
                    ospf2_areas.append(parts[5])
            elif parts[3] == "ospf3" and len(parts) >= 6 and parts[4] == "area":
                if parts[5] not in ospf3_areas:
                    ospf3_areas.append(parts[5])
            elif parts[3] == "kernel" and len(parts) >= 5 and parts[4] == "maximumpaths":
                routed_opts["kernel_maximum_paths"] = _to_int(entry.value)
            elif parts[3] == "router-options" and len(parts) >= 5 and parts[4] == "multithreading":
                routed_opts["multithreading"] = _is_truthy(entry.value)

        elif root not in _KNOWN_MODELED_ROOTS:
            unmodeled_counts[root] = unmodeled_counts.get(root, 0) + 1

    out: list[GaiaEvaluation] = []
    if tls_enabled:
        system["tls_enabled"] = tls_enabled
    if tls_supported:
        system["tls_supported"] = tls_supported
    if system:
        out.append(GaiaEvaluation("gaia-system", "system", system, set(system)))
    if pwcontrol:
        out.append(GaiaEvaluation("gaia-pwcontrol", "pwcontrol", pwcontrol, set(pwcontrol)))
    if dns or dns_resolvers:
        if dns_resolvers:
            dns["resolvers"] = [addr for _, addr in sorted(dns_resolvers)]
        out.append(GaiaEvaluation("gaia-dns", "dns", dns, set(dns)))
    if ntp or ntp_servers:
        if ntp_servers:
            ntp["servers"] = list(ntp_servers.values())
        out.append(GaiaEvaluation("gaia-ntp", "ntp", ntp, set(ntp)))
    if hosts_v4 or hosts_v6:
        hosts_val: dict[str, Any] = {}
        if hosts_v4:
            hosts_val["ipv4_hosts"] = hosts_v4
        if hosts_v6:
            hosts_val["ipv6_hosts"] = hosts_v6
        out.append(GaiaEvaluation("gaia-hosts", "hosts", hosts_val, set(hosts_val)))
    if syslog or syslog_remote:
        if syslog_remote:
            syslog["remote_servers"] = list(syslog_remote.values())
        out.append(GaiaEvaluation("gaia-syslog", "syslog", syslog, set(syslog)))
    if snmp or snmp_trap_receivers or snmp_ro_users or snmp_v3_users or snmp_enabled_traps:
        if snmp_trap_receivers:
            snmp["trap_receivers"] = snmp_trap_receivers
        if snmp_ro_users:
            snmp["ro_users"] = snmp_ro_users
        if snmp_v3_users:
            snmp["v3_users"] = list(snmp_v3_users.values())
        if snmp_enabled_traps:
            snmp["enabled_traps"] = snmp_enabled_traps
        out.append(GaiaEvaluation("gaia-snmp", "snmp", snmp, set(snmp)))
    if aaa or aaa_order or tacacs_servers:
        if aaa_order:
            aaa["auth_order"] = [method for _, method in sorted(aaa_order)]
        if tacacs_servers:
            aaa["tacacs_servers"] = list(tacacs_servers.values())
        out.append(GaiaEvaluation("gaia-aaa", "aaa", aaa, set(aaa)))
    for job_name, job_data in backups.items():
        out.append(GaiaEvaluation("gaia-backup-scheduled", job_name, job_data, set(job_data)))
    for snap_name, snap_data in snapshots.items():
        out.append(GaiaEvaluation("gaia-snapshot-scheduled", snap_name, snap_data, set(snap_data)))
    if ospf2_areas:
        routed_opts["ospf2_areas"] = ospf2_areas
    if ospf3_areas:
        routed_opts["ospf3_areas"] = ospf3_areas
    if routed_opts:
        out.append(GaiaEvaluation("gaia-routing-options", "routed", routed_opts, set(routed_opts)))
    if unmodeled_counts:
        out.append(GaiaEvaluation("gaia-confd-unmodeled", "unmodeled-namespaces", {"namespaces": unmodeled_counts}, {"namespaces"}))
    return out


def evaluate_gaia_confd_initial(doc: GaiaConfdDocument) -> list[GaiaEvaluation]:
    """Evaluate a parsed GaiaConfdDocument into typed and inventory GaiaEvaluations."""
    return [
        *_evaluate_interfaces(doc),
        *_evaluate_static_routes(doc),
        *_evaluate_users_and_rba(doc),
        *_evaluate_inventory_sections(doc),
    ]


__all__ = ["evaluate_gaia_confd_initial"]
