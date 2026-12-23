"""Evaluator converting Gaia confd initial entries into GaiaEvaluation records."""

from __future__ import annotations

from typing import Any

from .command_evaluator import GaiaEvaluation
from .confd_parser import GaiaConfdDocument, GaiaConfdEntry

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


def _confd_boolean(value: str | None) -> bool | None:
    if value is None:
        return None
    normalized = value.strip().lower()
    if normalized in {"t", "true", "on", "yes", "1", "enabled"}:
        return True
    if normalized in {"f", "false", "off", "no", "0", "disabled"}:
        return False
    return None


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


def _evaluate_bonding(
    doc: GaiaConfdDocument, consumed: _ConfdConsumption, owned: set[str],
) -> dict[str, dict[str, Any]]:
    groups: dict[str, dict[str, Any]] = {}
    fields = {
        "mode": "bond_mode", "lacp_rate": "bond_lacp_rate",
        "xmit_hash_policy": "bond_xmit_hash_policy", "mii_interval": "bond_mii_interval",
        "up_delay": "bond_up_delay", "down_delay": "bond_down_delay", "primary": "bond_primary",
    }
    numeric = {"mii_interval", "up_delay", "down_delay"}
    for entry in doc.entries:
        parts = entry.parts
        if parts == ("bonding", "group"):
            consumed.structure(entry)
            continue
        if len(parts) < 4 or parts[:2] != ("bonding", "group"):
            if len(parts) == 3 and parts[:2] == ("bonding", "group") and parts[2] in owned:
                consumed.structure(entry)
            continue
        if parts[2] not in owned:
            continue
        group = groups.setdefault(parts[2], {})
        attr = parts[3]
        if len(parts) == 4 and attr in fields:
            value = _to_int(entry.value) if attr in numeric else entry.value
            if attr not in numeric or isinstance(value, int):
                group[fields[attr]] = value
                consumed.leaf(entry)
        elif len(parts) == 5 and attr == "port":
            group.setdefault("bond_ports", {})[parts[4]] = _confd_boolean(entry.value)
            consumed.boolean(entry)
    for group in groups.values():
        if "bond_ports" in group:
            group["bond_members"] = [name for name, enabled in group["bond_ports"].items() if enabled is True]
    return groups


def _evaluate_interfaces(doc: GaiaConfdDocument, consumed: _ConfdConsumption) -> list[GaiaEvaluation]:
    interfaces: dict[str, dict[str, Any]] = {}
    line_numbers: dict[str, int] = {}
    address_states: dict[tuple[str, str, str], bool | None] = {}
    address_masks: dict[tuple[str, str, str], int] = {}

    for entry in doc.entries:
        parts = entry.parts
        if parts[0] != "interface" or len(parts) < 2:
            continue
        iface = parts[1]
        data = interfaces.setdefault(iface, {})

        if len(parts) == 2:
            consumed.structure(entry)
        elif len(parts) == 3 and parts[2] == "state":
            state = _confd_boolean(entry.value)
            data["state"] = "on" if state is True else "off" if state is False else None
            consumed.boolean(entry)
        elif len(parts) == 3 and parts[2] == "link_speed":
            data["link_speed"] = entry.value
            consumed.leaf(entry)
        elif len(parts) == 3 and parts[2] in {"comments", "comment"}:
            data["comments"] = entry.value
            consumed.leaf(entry)
        elif len(parts) == 3 and parts[2] in {
            "instance", "label", "depend_on", "link_speed", "speed", "duplex", "duplicity", "original_macaddr",
        }:
            field = "routing_instance" if parts[2] == "instance" else parts[2]
            data[field] = entry.value
            consumed.leaf(entry)
        elif len(parts) == 3 and parts[2] in {"auto_negotiation", "monitor_mode"}:
            data[parts[2]] = _confd_boolean(entry.value)
            consumed.boolean(entry)
        elif len(parts) == 3 and parts[2] == "mtu":
            mtu = _to_int(entry.value)
            if isinstance(mtu, int):
                data["mtu"] = mtu
                consumed.leaf(entry)
        elif len(parts) == 3 and parts[2] in {"bondid", "bond_id"}:
            data["bond_group" if parts[2] == "bondid" else "bond_member_of"] = entry.value
            consumed.leaf(entry)
        elif len(parts) == 4 and parts[2] == "ipaddr":
            address_states[(iface, "ipv4", parts[3])] = _confd_boolean(entry.value)
            consumed.boolean(entry)
        elif len(parts) == 5 and parts[2] == "ipaddr" and parts[4] == "mask":
            mask_val = _to_int(entry.value)
            if isinstance(mask_val, int):
                address_masks[(iface, "ipv4", parts[3])] = mask_val
                consumed.leaf(entry)
        elif len(parts) == 4 and parts[2] == "ip6addr":
            address_states[(iface, "ipv6", parts[3])] = _confd_boolean(entry.value)
            consumed.boolean(entry)
        elif len(parts) == 5 and parts[2] == "ip6addr" and parts[4] == "mask":
            mask_val = _to_int(entry.value)
            if isinstance(mask_val, int):
                address_masks[(iface, "ipv6", parts[3])] = mask_val
                consumed.leaf(entry)

        if entry.line_number in consumed.leaves or entry.line_number in consumed.structures:
            line_numbers.setdefault(iface, entry.line_number)
    for (iface, family, address), state in address_states.items():
        if state is True:
            interfaces[iface].setdefault(f"{family}_address", address)
    for (iface, family, address), mask in address_masks.items():
        data = interfaces[iface]
        if (iface, family, address) not in address_states:
            data.setdefault(f"{family}_address", address)
        if data.get(f"{family}_address") == address:
            data["mask_length" if family == "ipv4" else "ipv6_mask_length"] = mask
    owners: dict[str, list[str]] = {}
    for name, data in interfaces.items():
        if data.get("bond_group"):
            owners.setdefault(data["bond_group"], []).append(name)
    groups = _evaluate_bonding(doc, consumed, {group for group, names in owners.items() if len(names) == 1})
    for group_id, names in owners.items():
        if len(names) == 1 and group_id in groups:
            interfaces[names[0]].update(groups[group_id])

    return [
        GaiaEvaluation(
            kind="interface",
            identity=iface,
            values=values,
            explicit_fields=set(values),
            source_line=line_numbers[iface],
        )
        for iface, values in interfaces.items() if iface in line_numbers
    ]


def _evaluate_static_routes(doc: GaiaConfdDocument, consumed: _ConfdConsumption) -> list[GaiaEvaluation]:
    routes: dict[tuple[str, str, str], dict[str, Any]] = {}
    hops_map: dict[tuple[str, str, str], dict[str, dict[str, Any]]] = {}
    line_numbers: dict[tuple[str, str, str], int] = {}

    for entry in doc.entries:
        parts = entry.parts
        if len(parts) == 3 and parts[:2] == ("routed", "instance"):
            consumed.structure(entry)
            continue
        if (len(parts) == 4 and parts[:2] == ("routed", "instance")
                and parts[3] in {"static", "static6"}):
            consumed.structure(entry)
            continue
        if len(parts) < 5 or parts[0] != "routed" or parts[1] != "instance":
            continue
        static_kind = parts[3]
        if static_kind not in {"static", "static6"}:
            continue
        family = "ipv6" if static_kind == "static6" else "ipv4"
        kind = f"static-route-{family}"
        instance = parts[2]

        rest = parts[4:]
        if not rest:
            continue

        if rest[0] == "default":
            identity = "default"
            tail = rest[1:]
            route_key = (instance, kind, identity)
            route = routes.setdefault(route_key, {
                "routing_instance": instance, "address_family": family, "default": True,
            })
        elif rest[0] == "network" and len(rest) >= 4 and rest[2] == "masklen":
            identity = f"{rest[1]}/{rest[3]}"
            tail = rest[4:]
            route_key = (instance, kind, identity)
            dest_field = "ipv6_destination" if family == "ipv6" else "ipv4_destination"
            route = routes.setdefault(route_key, {
                "routing_instance": instance, "address_family": family, dest_field: identity,
            })
        else:
            continue

        if not tail:
            if entry.value is not None:
                route["enabled"] = _confd_boolean(entry.value)
            consumed.boolean(entry)
            line_numbers.setdefault(route_key, entry.line_number)
            continue

        if tail in {("gateway",), ("gateway", "address"), ("interface",)}:
            consumed.structure(entry)
            line_numbers.setdefault(route_key, entry.line_number)
            continue
        hops = hops_map.setdefault(route_key, {})
        if (tail[0] == "gateway" and tail[1:2] == ("address",)
                and (len(tail) == 3 or len(tail) == 4 and tail[3] in {"off", "priority", "rank"})):
            gw = tail[2]
            hop = hops.setdefault(f"gw:{gw}", {"next_hop_type": "gateway", "gateway": gw})
            if len(tail) == 3 and entry.value is not None:
                hop["enabled"] = _confd_boolean(entry.value)
            elif len(tail) >= 4 and tail[3] == "off":
                hop["enabled"] = False
            elif len(tail) >= 4 and tail[3] in {"priority", "rank"}:
                hop[tail[3]] = _to_int(entry.value)
            if len(tail) == 3 or len(tail) == 4 and tail[3] == "off":
                consumed.boolean(entry)
            else:
                consumed.leaf(entry)
        elif (tail[0] == "interface"
              and (len(tail) == 2 or len(tail) == 3 and tail[2] in {"priority", "rank"})):
            iface = tail[1]
            hop = hops.setdefault(f"if:{iface}", {"next_hop_type": "interface", "interface": iface})
            if len(tail) == 2 and entry.value is not None:
                hop["enabled"] = _confd_boolean(entry.value)
            elif len(tail) >= 3 and tail[2] in {"priority", "rank"}:
                hop[tail[2]] = _to_int(entry.value)
            if len(tail) == 2:
                consumed.boolean(entry)
            else:
                consumed.leaf(entry)
        elif len(tail) == 1 and tail[0] in {"blackhole", "reject"}:
            nh_type = tail[0]
            hop = hops.setdefault(nh_type, {"next_hop_type": nh_type, nh_type: True})
            if entry.value is not None:
                hop["enabled"] = _confd_boolean(entry.value)
            consumed.boolean(entry)
        elif len(tail) == 1 and tail[0] == "rank":
            route["rank"] = _to_int(entry.value)
            consumed.leaf(entry)
        elif len(tail) == 1 and tail[0] == "comment":
            route["comment"] = entry.value
            consumed.leaf(entry)
        if entry.line_number in consumed.leaves:
            line_numbers.setdefault(route_key, entry.line_number)

    evaluations: list[GaiaEvaluation] = []
    for route_key, route in routes.items():
        if route_key not in line_numbers:
            continue
        hops = list(hops_map.get(route_key, {}).values())
        if hops:
            route["next_hops"] = hops
        evaluations.append(
            GaiaEvaluation(
                kind=route_key[1],
                identity=route_key[2],
                values=route,
                explicit_fields=set(route),
                source_line=line_numbers[route_key],
            )
        )
    return evaluations


def _evaluate_users_and_rba(doc: GaiaConfdDocument, consumed: _ConfdConsumption) -> list[GaiaEvaluation]:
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
            if len(parts) == 2:
                consumed.structure(entry)
            elif len(parts) == 3:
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
                if attr in {"uid", "gid", "homedir", "shell", "realname", "gecos", "passwd"}:
                    consumed.leaf(entry)
            if entry.line_number in consumed.leaves or entry.line_number in consumed.structures:
                user_lines.setdefault(uname, entry.line_number)
        elif parts[0] == "mrma" and len(parts) >= 4:
            if parts[1] == "roles" and parts[2] == "role":
                rname = parts[3]
                role = roles.setdefault(rname, {})
                if len(parts) == 4:
                    consumed.structure(entry)
                elif len(parts) == 7 and parts[4] == "rw" and parts[5] == "feature":
                    if _is_truthy(entry.value):
                        role.setdefault("read_write_features", []).append(parts[6])
                    consumed.boolean(entry)
                elif len(parts) == 7 and parts[4] == "ro" and parts[5] == "feature":
                    if _is_truthy(entry.value):
                        role.setdefault("read_only_features", []).append(parts[6])
                    consumed.boolean(entry)
                elif len(parts) == 5 and parts[4] == "all_features":
                    role["all_features"] = _is_truthy(entry.value)
                    consumed.boolean(entry)
                if entry.line_number in consumed.leaves or entry.line_number in consumed.structures:
                    role_lines.setdefault(rname, entry.line_number)
            elif parts[1] == "users" and parts[2] == "user":
                uname = parts[3]
                asn = assignments.setdefault(uname, {"user": uname})
                if len(parts) == 4:
                    consumed.structure(entry)
                elif len(parts) == 6 and parts[4] == "role":
                    if _is_truthy(entry.value):
                        asn.setdefault("roles", []).append(parts[5])
                        if uname in users:
                            users[uname].setdefault("roles", []).append(parts[5])
                    consumed.boolean(entry)
                elif len(parts) == 6 and parts[4] == "access_mechanism":
                    if _is_truthy(entry.value):
                        asn.setdefault("access_mechanisms", []).append(parts[5])
                        if uname in users:
                            users[uname].setdefault("access_mechanisms", []).append(parts[5])
                    consumed.boolean(entry)
                if entry.line_number in consumed.leaves or entry.line_number in consumed.structures:
                    assignment_lines.setdefault(uname, entry.line_number)

    out: list[GaiaEvaluation] = []
    for uname, udata in users.items():
        if uname not in user_lines:
            continue
        if uname in assignments:
            for field in ("roles", "access_mechanisms"):
                if field in assignments[uname] and field not in udata:
                    udata[field] = list(assignments[uname][field])
        out.append(GaiaEvaluation("gaia-user", uname, udata, set(udata), user_lines[uname]))
    for rname, rdata in roles.items():
        if rname in role_lines:
            out.append(GaiaEvaluation("gaia-rba-role", rname, rdata, set(rdata), role_lines[rname]))
    for uname, adata in assignments.items():
        if uname in assignment_lines:
            out.append(GaiaEvaluation("gaia-rba-user-assignment", uname, adata, set(adata), assignment_lines[uname]))
    return out


def _evaluate_inventory_sections(doc: GaiaConfdDocument, consumed: _ConfdConsumption) -> list[GaiaEvaluation]:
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
    syslog_users: dict[str, list[str]] = {}
    syslog_files: dict[str, list[str]] = {}
    snmp: dict[str, Any] = {}
    snmp_trap_receivers: list[str] = []
    snmp_trap_versions: dict[str, str] = {}
    snmp_ro_users: list[str] = []
    snmp_v3_users: dict[str, dict[str, Any]] = {}
    snmp_enabled_traps: list[str] = []
    aaa: dict[str, Any] = {}
    aaa_order: list[tuple[int, str]] = []
    aaa_order_states: dict[str, bool] = {}
    tacacs_servers: dict[str, dict[str, Any]] = {}
    backups: dict[str, dict[str, Any]] = {}
    snapshots: dict[str, dict[str, Any]] = {}
    cron_jobs: dict[tuple[str, str], dict[str, Any]] = {}
    ssh_enabled_keys: list[str] = []
    ssh_supported_keys: list[str] = []
    ssh_settings: dict[str, Any] = {}
    routed_opts: dict[str, Any] = {}
    ospf2_areas: list[str] = []
    ospf3_areas: list[str] = []
    import_protocols: list[str] = []
    export_protocols: list[str] = []
    pim6_enabled = False
    tls_enabled: list[str] = []
    tls_supported: list[str] = []

    for entry in doc.entries:
        parts = entry.parts
        root = parts[0]

        if root == "machine" and len(parts) == 2 and parts[1] == "hostname":
            system["hostname"] = entry.value
            consumed.leaf(entry)
        elif root == "management" and len(parts) == 2 and parts[1] == "interface":
            system["management_interface"] = entry.value
            consumed.leaf(entry)
        elif root == "timezone" and len(parts) == 1:
            system["timezone"] = entry.value
            consumed.leaf(entry)
        elif root == "version" and len(parts) == 1:
            system["gaia_db_version"] = entry.value
            consumed.leaf(entry)
        elif root == "netaccess" and len(parts) == 2 and parts[1] == "telnet":
            system["telnet_enabled"] = _is_truthy(entry.value)
            consumed.boolean(entry)
        elif root == "web" and len(parts) == 2 and parts[1] == "session-timeout":
            system["web_session_timeout"] = _to_int(entry.value)
            consumed.leaf(entry)
        elif root == "httpd" and len(parts) == 2:
            if parts[1] == "port":
                system["http_port"] = _to_int(entry.value)
                consumed.leaf(entry)
            elif parts[1] == "ssl_port":
                system["https_port"] = _to_int(entry.value)
                consumed.leaf(entry)
            elif parts[1] == "ssl_level":
                system["http_ssl_level"] = _to_int(entry.value)
                consumed.leaf(entry)
            elif parts[1] == "toutsession":
                system["http_session_timeout"] = _to_int(entry.value)
                consumed.leaf(entry)
            elif parts[1] in {"urlvngstate", "urlsession", "cookievngstate", "cookiesession"}:
                system[f"http_{parts[1]}"] = _is_truthy(entry.value)
                consumed.boolean(entry)
        elif root == "ssl" and len(parts) == 4 and parts[1] == "tls":
            if parts[2] == "enabled":
                if _is_truthy(entry.value):
                    tls_enabled.append(parts[3])
                consumed.boolean(entry)
            elif parts[2] == "supported":
                if _is_truthy(entry.value):
                    tls_supported.append(parts[3])
                consumed.boolean(entry)
        elif root == "ip" and len(parts) == 3 and parts[1] == "arp":
            if parts[2] == "cache_size":
                system["arp_cache_size"] = _to_int(entry.value)
                consumed.leaf(entry)
            elif parts[2] == "validity_timeout":
                system["arp_validity_timeout"] = _to_int(entry.value)
                consumed.leaf(entry)
        elif root == "expertpwd" and len(parts) == 2 and parts[1] == "PWD":
            if _is_configured_secret(entry.value):
                system["expert_password_configured"] = True
            consumed.leaf(entry)
        elif root == "grub2pwd" and len(parts) == 2 and parts[1] == "PWD":
            if _is_configured_secret(entry.value):
                system["grub_password_configured"] = True
            consumed.leaf(entry)
        elif root == "message" and len(parts) >= 3:
            if parts[1] == "banner" and parts[2] == "status":
                system["banner_configured"] = _is_truthy(entry.value)
                consumed.boolean(entry)
            elif parts[1] == "motd" and parts[2] == "status":
                system["motd_configured"] = _is_truthy(entry.value)
                consumed.boolean(entry)
            elif parts[1] == "caption" and parts[2] == "status":
                system["caption_configured"] = _is_truthy(entry.value)
                consumed.boolean(entry)
            elif parts[1] in {"banner", "motd"} and parts[2] == "chunks":
                system[f"{parts[1]}_chunks"] = _to_int(entry.value)
                consumed.leaf(entry)
            elif parts[1] in {"banner", "motd"} and parts[2] in {"default", "content"}:
                consumed.structure(entry)

        elif root == "ssh" and len(parts) >= 2:
            if parts[1] == "public-key" and len(parts) == 4 and parts[2] in {"enabled", "supported"}:
                if _is_truthy(entry.value):
                    target_list = ssh_enabled_keys if parts[2] == "enabled" else ssh_supported_keys
                    if parts[3] not in target_list:
                        target_list.append(parts[3])
                consumed.boolean(entry)
            elif len(parts) == 2 and parts[1].lower() in {
                "port", "protocol", "ciphers", "macs", "kex", "permitrootlogin",
                "passwordauthentication", "clientaliveinterval", "clientalivecountmax", "maxauthtries",
            }:
                ssh_settings[parts[1]] = _is_truthy(entry.value) if entry.value in {"t", "f", "on", "off"} else _to_int(entry.value)
                consumed.leaf(entry)

        elif root == "cron" and len(parts) >= 4 and parts[2] == "job":
            job = cron_jobs.setdefault((parts[1], parts[3]), {"user": parts[1], "name": parts[3]})
            if len(parts) == 4:
                job["enabled"] = _is_truthy(entry.value)
                consumed.boolean(entry)
            elif len(parts) == 5 and parts[4] in {
                "command", "minutes", "hours", "daysinmonth", "months", "daysinweek", "startup",
            }:
                job[parts[4]] = _to_int(entry.value) if parts[4] == "startup" else entry.value
                consumed.leaf(entry)

        elif root == "pwcontrol" and (
            len(parts) == 2 and parts[1] in _PWCONTROL_FIELDS or
            len(parts) == 3 and parts[1] in {"upper", "lower", "digit", "other"}
            and parts[2] in {"weight", "cap"} or
            len(parts) == 3 and parts[1] == "tally" and parts[2] in {"time", "max"}
        ):
            pwcontrol["_".join(parts[1:])] = _is_truthy(entry.value) if entry.value in {"t", "f"} else _to_int(entry.value)
            consumed.leaf(entry)

        elif root == "resolv" and len(parts) >= 2:
            if len(parts) == 2 and parts[1] == "mode":
                dns["mode"] = entry.value
                consumed.leaf(entry)
            elif parts[1] == "resolver" and len(parts) == 3:
                if entry.value:
                    order = int(parts[2]) if parts[2].isdigit() else 999
                    dns_resolvers.append((order, entry.value))
                consumed.leaf(entry)

        elif root == "ntp" and len(parts) >= 2:
            if len(parts) == 2 and parts[1] == "preferred":
                ntp["preferred"] = entry.value
                consumed.leaf(entry)
            elif (parts[1] == "server" and
                  (len(parts) == 3 or len(parts) == 4 and parts[3] in {"version", "type"})):
                srv = ntp_servers.setdefault(parts[2], {"server": parts[2]})
                if len(parts) == 3:
                    consumed.structure(entry)
                elif len(parts) == 4 and parts[3] in {"version", "type"}:
                    srv[parts[3]] = _to_int(entry.value) if parts[3] == "version" else entry.value
                    consumed.leaf(entry)

        elif root == "hosts" and len(parts) == 3 and parts[1] in {"v4", "v6"}:
            consumed.structure(entry)
        elif root == "hosts" and len(parts) == 4 and parts[3] == "address" and entry.value:
            if parts[1] == "v4":
                hosts_v4[parts[2]] = entry.value
                consumed.leaf(entry)
            elif parts[1] == "v6":
                hosts_v6[parts[2]] = entry.value
                consumed.leaf(entry)

        elif root == "syslog" and len(parts) >= 2:
            if len(parts) == 2 and parts[1] == "sendaudittomgmt":
                syslog["send_audit_to_mgmt"] = _is_truthy(entry.value)
                consumed.boolean(entry)
            elif (parts[1] == "action" and parts[2:3] == ("remote",) and
                  (len(parts) == 4 or len(parts) == 5 and parts[4] in {"selector", "port", "protocol"})):
                srv = syslog_remote.setdefault(parts[3], {"host": parts[3]})
                if len(parts) == 4:
                    consumed.structure(entry)
                elif len(parts) == 5 and parts[4] in {"selector", "port", "protocol"}:
                    srv[parts[4]] = _to_int(entry.value) if parts[4] == "port" else entry.value
                    consumed.leaf(entry)
            elif parts[1] == "action" and parts[2:3] == ("user",) and len(parts) in {4, 6}:
                syslog_users.setdefault(parts[3], [])
                if len(parts) == 6 and parts[4] == "selector":
                    if parts[5] not in syslog_users[parts[3]]:
                        syslog_users[parts[3]].append(parts[5])
                    consumed.boolean(entry)
                elif len(parts) == 4:
                    consumed.structure(entry)
            elif parts[1] == "action" and parts[2:3] == ("file",) and len(parts) in {4, 6}:
                syslog_files.setdefault(parts[3], [])
                if len(parts) == 6 and parts[4] == "selector":
                    if parts[5] not in syslog_files[parts[3]]:
                        syslog_files[parts[3]].append(parts[5])
                    consumed.boolean(entry)
                elif len(parts) == 4:
                    consumed.structure(entry)

        elif root == "snmp" and len(parts) >= 2:
            if len(parts) == 2 and parts[1] in {"version", "mode", "syslocation"}:
                snmp[parts[1]] = entry.value
                consumed.leaf(entry)
            elif len(parts) == 2 and parts[1] == "trapUser":
                snmp["trap_user"] = entry.value
                consumed.leaf(entry)
            elif len(parts) == 2 and parts[1] == "trapsPollingFrequency":
                snmp["traps_polling_frequency"] = _to_int(entry.value)
                consumed.leaf(entry)
            elif parts[1] == "trap_rcv" and len(parts) == 3:
                if _is_truthy(entry.value):
                    snmp_trap_receivers.append(parts[2])
                consumed.boolean(entry)
            elif parts[1] == "trap_rcv" and len(parts) == 4 and parts[3] == "version" and entry.value:
                snmp_trap_versions[parts[2]] = entry.value
                consumed.leaf(entry)
            elif parts[1] == "roUser" and len(parts) == 3:
                if _is_truthy(entry.value):
                    snmp_ro_users.append(parts[2])
                consumed.boolean(entry)
            elif parts[1] == "traps" and len(parts) == 3:
                if entry.value == "on":
                    snmp_enabled_traps.append(parts[2])
                consumed.boolean(entry)
            elif (parts[1] == "v3" and parts[2:3] == ("user",) and
                  (len(parts) == 5 and parts[4] == "seclvl" or
                   len(parts) == 6 and parts[4] in {"auth", "priv"}
                   and parts[5] in {"proto", "key", "unlocalized_key"})):
                u = snmp_v3_users.setdefault(parts[3], {"name": parts[3]})
                if len(parts) == 5 and parts[4] == "seclvl":
                    u["seclvl"] = entry.value
                    consumed.leaf(entry)
                elif parts[4] == "auth" and len(parts) == 6:
                    if parts[5] == "proto":
                        u["auth_proto"] = entry.value
                        consumed.leaf(entry)
                    elif parts[5] in {"key", "unlocalized_key"}:
                        if _is_configured_secret(entry.value):
                            u["auth_key_configured"] = True
                        consumed.leaf(entry)
                elif parts[4] == "priv" and len(parts) == 6:
                    if parts[5] == "proto":
                        u["priv_proto"] = entry.value
                        consumed.leaf(entry)
                    elif parts[5] in {"key", "unlocalized_key"}:
                        if _is_configured_secret(entry.value):
                            u["priv_key_configured"] = True
                        consumed.leaf(entry)
            elif len(parts) == 4 and parts[1:3] == ("v3", "user"):
                consumed.structure(entry)
                snmp_v3_users.setdefault(parts[3], {"name": parts[3]})
            elif (len(parts) == 5 and parts[1:3] == ("v3", "user")
                  and parts[4] in {"octetName", "securityName"} and entry.value):
                u = snmp_v3_users.setdefault(parts[3], {"name": parts[3]})
                u[parts[4]] = entry.value
                consumed.leaf(entry)

        elif root == "aaa" and len(parts) >= 3:
            if parts[1] == "auth_order" and len(parts) == 3 and entry.value and entry.value.isdigit():
                aaa_order.append((int(entry.value), parts[2]))
                consumed.leaf(entry)
            elif parts[1] == "auth_order" and len(parts) == 4 and parts[3] == "state":
                aaa_order_states[parts[2]] = _is_truthy(entry.value)
                consumed.boolean(entry)
        elif (root == "aaa_tacp" and len(parts) == 5 and parts[1] == "auth_profile"
              and parts[3:5] == ("tacp_srv", "user-uid")):
            consumed.structure(entry)
        elif (root == "aaa_tacp" and len(parts) in {5, 6} and parts[1] == "auth_profile"
              and parts[3] == "tacp_srv" and (len(parts) == 5 or parts[5] in {"host", "timeout", "key"})):
            if len(parts) >= 5 and parts[4].isdigit():
                srv = tacacs_servers.setdefault(parts[4], {"id": parts[4]})
                if len(parts) == 5:
                    consumed.structure(entry)
                elif len(parts) == 6:
                    if parts[5] == "host":
                        srv["host"] = entry.value
                        consumed.leaf(entry)
                    elif parts[5] == "timeout":
                        srv["timeout"] = _to_int(entry.value)
                        consumed.leaf(entry)
                    elif parts[5] == "key":
                        if _is_configured_secret(entry.value):
                            srv["key_configured"] = True
                        consumed.leaf(entry)

        elif (root == "backup-scheduled" and (len(parts) == 2 or len(parts) == 3
              and parts[2] in {"password", "uploadPath", "type", "ip", "username", "created", "update"})):
            job = backups.setdefault(parts[1], {"name": parts[1]})
            if len(parts) == 2:
                consumed.structure(entry)
            elif len(parts) == 3:
                if parts[2] == "password":
                    if _is_configured_secret(entry.value):
                        job["password_configured"] = True
                    consumed.leaf(entry)
                elif parts[2] == "uploadPath":
                    job["upload_path"] = entry.value
                    consumed.leaf(entry)
                elif parts[2] in {"type", "ip", "username", "created", "update"}:
                    key_name = "updated" if parts[2] == "update" else parts[2]
                    job[key_name] = entry.value
                    consumed.leaf(entry)

        elif (root == "snapshot-scheduled" and (len(parts) == 2 or len(parts) == 3
              and parts[2] in {"activation", "target", "description", "min_snapshots", "max_snapshots", "disk_space_in_GB"})):
            snap = snapshots.setdefault(parts[1], {"name": parts[1]})
            if len(parts) == 2:
                consumed.structure(entry)
            elif len(parts) == 3 and parts[2] in {"activation", "target", "description", "min_snapshots", "max_snapshots", "disk_space_in_GB"}:
                snap[parts[2].lower()] = entry.value
                consumed.leaf(entry)

        elif root == "routed" and len(parts) >= 4 and parts[1] == "instance":
            if parts[3] == "ospf2" and len(parts) == 6 and parts[4] == "area":
                if parts[5] not in ospf2_areas:
                    ospf2_areas.append(parts[5])
                consumed.leaf(entry)
            elif parts[3] == "ospf3" and len(parts) == 6 and parts[4] == "area":
                if parts[5] not in ospf3_areas:
                    ospf3_areas.append(parts[5])
                consumed.leaf(entry)
            elif parts[3] == "kernel" and len(parts) == 5 and parts[4] == "maximumpaths":
                routed_opts["kernel_maximum_paths"] = _to_int(entry.value)
                consumed.leaf(entry)
            elif parts[3] == "router-options" and len(parts) == 5 and parts[4] == "multithreading":
                routed_opts["multithreading"] = _is_truthy(entry.value)
                consumed.boolean(entry)
            elif parts[3] in {"ospf2", "ospf3"} and len(parts) == 6 and parts[4] == "instance":
                consumed.structure(entry)
            elif parts[3] == "import_proto" and len(parts) >= 5:
                if parts[4] not in import_protocols:
                    import_protocols.append(parts[4])
                consumed.structure(entry)
            elif parts[3] == "export_proto" and len(parts) >= 5:
                if parts[4] not in export_protocols:
                    export_protocols.append(parts[4])
                consumed.structure(entry)
            elif parts[3] == "pim6":
                pim6_enabled = True
                consumed.structure(entry)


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
    if syslog or syslog_remote or syslog_users or syslog_files:
        if syslog_remote:
            syslog["remote_servers"] = list(syslog_remote.values())
        if syslog_users:
            syslog["user_actions"] = syslog_users
        if syslog_files:
            syslog["file_actions"] = syslog_files
        out.append(GaiaEvaluation("gaia-syslog", "syslog", syslog, set(syslog)))
    if snmp or snmp_trap_receivers or snmp_ro_users or snmp_v3_users or snmp_enabled_traps:
        if snmp_trap_receivers:
            snmp["trap_receivers"] = snmp_trap_receivers
        if snmp_trap_versions:
            snmp["trap_receiver_versions"] = snmp_trap_versions
        if snmp_ro_users:
            snmp["ro_users"] = snmp_ro_users
        if snmp_v3_users:
            snmp["v3_users"] = list(snmp_v3_users.values())
        if snmp_enabled_traps:
            snmp["enabled_traps"] = snmp_enabled_traps
        out.append(GaiaEvaluation("gaia-snmp", "snmp", snmp, set(snmp)))
    if aaa or aaa_order or aaa_order_states or tacacs_servers:
        if aaa_order:
            aaa["auth_order"] = [method for _, method in sorted(aaa_order)]
        if aaa_order_states:
            aaa["auth_order_states"] = aaa_order_states
        if tacacs_servers:
            aaa["tacacs_servers"] = list(tacacs_servers.values())
        out.append(GaiaEvaluation("gaia-aaa", "aaa", aaa, set(aaa)))
    if ssh_enabled_keys or ssh_supported_keys or ssh_settings:
        ssh_val: dict[str, Any] = dict(ssh_settings)
        if ssh_enabled_keys:
            ssh_val["enabled_public_key_algorithms"] = ssh_enabled_keys
        if ssh_supported_keys:
            ssh_val["supported_public_key_algorithms"] = ssh_supported_keys
        out.append(GaiaEvaluation("gaia-ssh", "ssh", ssh_val, set(ssh_val)))
    for job_data in cron_jobs.values():
        out.append(GaiaEvaluation("gaia-cron-job", f"{job_data['user']}:{job_data['name']}", job_data, set(job_data)))
    for job_name, job_data in backups.items():
        out.append(GaiaEvaluation("gaia-backup-scheduled", job_name, job_data, set(job_data)))
    for snap_name, snap_data in snapshots.items():
        out.append(GaiaEvaluation("gaia-snapshot-scheduled", snap_name, snap_data, set(snap_data)))
    if ospf2_areas:
        routed_opts["ospf2_areas"] = ospf2_areas
    if ospf3_areas:
        routed_opts["ospf3_areas"] = ospf3_areas
    if import_protocols:
        routed_opts["import_protocols"] = import_protocols
    if export_protocols:
        routed_opts["export_protocols"] = export_protocols
    if pim6_enabled:
        routed_opts["pim6_enabled"] = True
    if routed_opts:
        out.append(GaiaEvaluation("gaia-routing-options", "routed", routed_opts, set(routed_opts)))
    return out


_SAFE_NAMESPACES = _KNOWN_MODELED_ROOTS | {
    "bonding", "zoneinfo", "mdps", "ssh", "cron", "installer", "process", "command", "group",
}
_PWCONTROL_FIELDS = frozenset({
    "minlen", "maxlen", "maxpasslen", "minlower", "minupper", "minnumber", "minspecial",
    "hashing-algorithm", "history_len", "chggracedays", "chgwarndays", "ckpalind", "expiry",
    "history", "inichglevel", "minscore", "nonuse_days", "lockout", "deny",
})


class _ConfdConsumption:
    """Account for source lines without retaining unknown keys or values."""

    def __init__(self) -> None:
        self.leaves: set[int] = set()
        self.structures: set[int] = set()
        self.inactive: set[int] = set()

    def leaf(self, entry: GaiaConfdEntry) -> None:
        self.leaves.add(entry.line_number)
        self.structures.discard(entry.line_number)

    def structure(self, entry: GaiaConfdEntry) -> None:
        if entry.line_number not in self.leaves:
            self.structures.add(entry.line_number)

    def boolean(self, entry: GaiaConfdEntry) -> None:
        self.leaf(entry)
        if _confd_boolean(entry.value) is False:
            self.inactive.add(entry.line_number)

    def summary(self, doc: GaiaConfdDocument) -> dict[str, Any]:
        unknown: dict[str, list[int]] = {}
        for entry in doc.entries:
            if entry.line_number in self.leaves or entry.line_number in self.structures:
                continue
            root = entry.parts[0]
            namespace = root if root in _SAFE_NAMESPACES else "unknown"
            unknown.setdefault(namespace, []).append(entry.line_number)
        ranges = {}
        omitted = {}
        for namespace, lines in unknown.items():
            spans: list[list[int]] = []
            for line in lines:
                if spans and spans[-1][1] + 1 == line:
                    spans[-1][1] = line
                else:
                    spans.append([line, line])
            ranges[namespace] = spans[:32]
            if len(spans) > 32:
                omitted[namespace] = sum(end - start + 1 for start, end in spans[32:])
        return {
            "namespaces": {name: len(lines) for name, lines in unknown.items()},
            "line_ranges": ranges,
            "omitted_line_counts": omitted,
            "totals": {
                "source_entries": len(doc.entries), "recognized": len(self.leaves),
                "structural": len(self.structures), "unmodeled": sum(map(len, unknown.values())),
                "inactive": len(self.inactive),
            },
            "inactive_line_numbers": sorted(self.inactive)[:128],
            "inactive_lines_omitted": max(0, len(self.inactive) - 128),
        }


def evaluate_gaia_confd_initial(doc: GaiaConfdDocument) -> list[GaiaEvaluation]:
    """Evaluate a parsed GaiaConfdDocument into typed and inventory GaiaEvaluations."""
    consumed = _ConfdConsumption()
    out = [
        *_evaluate_interfaces(doc, consumed),
        *_evaluate_static_routes(doc, consumed),
        *_evaluate_users_and_rba(doc, consumed),
        *_evaluate_inventory_sections(doc, consumed),
    ]
    values = consumed.summary(doc)
    kind, name = (("gaia-confd-unmodeled", "unmodeled-namespaces")
                  if values["namespaces"] else ("gaia-confd-accounting", "source-accounting"))
    out.append(GaiaEvaluation(kind, name, values, set(values)))
    return out


__all__ = ["evaluate_gaia_confd_initial"]
