from __future__ import annotations

from typing import Any

from .shared import _project


def _build_gaia_sections(
    config: Any, source_inventory: tuple[Any, ...], ref_names
) -> dict[str, list[dict[str, Any]]]:
    """Project Gaia OS, user, RBA, and service records into standard web preview section buckets."""
    out: dict[str, list[dict[str, Any]]] = {}

    admins = [
        {
            "name": u.name,
            "uid": u.uid,
            "gid": u.gid,
            "home": u.home,
            "shell": u.shell,
            "roles": ref_names(u.roles),
            "access_mechanisms": list(u.access_mechanisms or ()),
            "password_configured": bool(u.raw_extra.get("password_configured")),
            "scope": u.domain,
            "source_plane": u.source_plane,
        }
        for u in config.gaia_users
    ]
    if admins:
        out["administrators"] = admins

    roles = [
        {
            "name": r.name,
            "all_features": r.all_features,
            "read_write_features": list(r.read_write_features or ()),
            "read_only_features": list(r.read_only_features or ()),
            "virtual_system_access": list(r.virtual_system_access or ()),
            "permissions": list(r.permissions or ()),
            "scope": r.domain,
        }
        for r in config.gaia_rba_roles
    ]
    if roles:
        out["admin_roles"] = roles

    tacacs_servers: list[dict[str, Any]] = []
    system_global: list[dict[str, Any]] = []
    system_dns: list[dict[str, Any]] = []
    system_ntp: list[dict[str, Any]] = []
    system_password_policies: list[dict[str, Any]] = []
    snmp_sysinfo: list[dict[str, Any]] = []
    snmp_users: list[dict[str, Any]] = []
    syslog_settings: list[dict[str, Any]] = []
    scp_server_profiles: list[dict[str, Any]] = []
    inventory_rows: list[dict[str, Any]] = []

    for item in source_inventory:
        obj_type = getattr(item, "object_type", None)
        if obj_type == "gaia-show-evidence":
            continue
        values = dict(getattr(item, "values", {}) or {})
        inventory_rows.append(
            {
                "type": obj_type,
                "name": getattr(item, "name", None),
                "source_plane": getattr(item, "source_plane", None),
                "command": getattr(item, "command", None),
                "details": _project(values),
            }
        )

        if obj_type == "gaia-aaa":
            auth_order = list(values.get("auth_order") or ())
            for srv in values.get("tacacs_servers") or ():
                tacacs_servers.append(
                    {
                        "name": f"tacacs-{srv.get('id')}",
                        "server": srv.get("host"),
                        "timeout": srv.get("timeout"),
                        "key_configured": bool(srv.get("key_configured")),
                        "auth_order": auth_order,
                    }
                )
        elif obj_type == "gaia-system":
            system_global.append(
                {
                    "hostname": values.get("hostname"),
                    "management_interface": values.get("management_interface"),
                    "timezone": values.get("timezone"),
                    "version": values.get("gaia_db_version"),
                    "admintimeout": values.get("web_session_timeout"),
                    "admin_port": values.get("http_port"),
                    "admin_sport": values.get("https_port"),
                    "telnet_enabled": values.get("telnet_enabled"),
                    "tls_enabled": values.get("tls_enabled"),
                    "tls_supported": values.get("tls_supported"),
                    "arp_cache_size": values.get("arp_cache_size"),
                    "arp_validity_timeout": values.get("arp_validity_timeout"),
                    "banner_configured": values.get("banner_configured"),
                    "motd_configured": values.get("motd_configured"),
                    "expert_password_configured": values.get(
                        "expert_password_configured"
                    ),
                    "grub_password_configured": values.get("grub_password_configured"),
                }
            )
        elif obj_type == "gaia-dns":
            resolvers = list(values.get("resolvers") or ())
            system_dns.append(
                {
                    "mode": values.get("mode"),
                    "primary": resolvers[0] if resolvers else None,
                    "secondary": resolvers[1] if len(resolvers) > 1 else None,
                    "resolvers": resolvers,
                }
            )
        elif obj_type == "gaia-ntp":
            preferred = values.get("preferred")
            servers = list(values.get("servers") or ())
            if servers:
                for srv in servers:
                    system_ntp.append(
                        {
                            "server": srv.get("server"),
                            "preferred": preferred,
                            "type": srv.get("type"),
                            "version": srv.get("version"),
                        }
                    )
            elif preferred:
                system_ntp.append({"preferred": preferred})
        elif obj_type == "gaia-pwcontrol":
            system_password_policies.append(
                {
                    "minimum_length": values.get("minlen"),
                    "hashing_algorithm": values.get("hashing-algorithm"),
                    "minscore": values.get("minscore"),
                    "history": values.get("history"),
                    "history_len": values.get("history_len"),
                    "expiry": values.get("expiry"),
                    "nonuse_days": values.get("nonuse_days"),
                    "tally_max": values.get("tally_max"),
                    "tally_time": values.get("tally_time"),
                }
            )
        elif obj_type == "gaia-snmp":
            snmp_sysinfo.append(
                {
                    "version": values.get("version"),
                    "mode": values.get("mode"),
                    "location": values.get("syslocation"),
                    "trap_user": values.get("trap_user"),
                    "traps_polling_frequency": values.get("traps_polling_frequency"),
                    "trap_receivers": values.get("trap_receivers"),
                    "ro_users": values.get("ro_users"),
                    "enabled_traps": values.get("enabled_traps"),
                }
            )
            for u in values.get("v3_users") or ():
                snmp_users.append(
                    {
                        "name": u.get("name"),
                        "security_level": u.get("seclvl"),
                        "auth_proto": u.get("auth_proto"),
                        "auth_pwd_configured": bool(u.get("auth_key_configured")),
                        "priv_proto": u.get("priv_proto"),
                        "priv_pwd_configured": bool(u.get("priv_key_configured")),
                    }
                )
        elif obj_type == "gaia-syslog":
            send_audit = values.get("send_audit_to_mgmt")
            for idx, srv in enumerate(values.get("remote_servers") or (), 1):
                syslog_settings.append(
                    {
                        "syslog_name": f"remote-{idx}",
                        "server": srv.get("host"),
                        "port": srv.get("port"),
                        "mode": srv.get("protocol"),
                        "selector": srv.get("selector"),
                        "send_audit_to_mgmt": send_audit,
                    }
                )
        elif obj_type == "gaia-backup-scheduled":
            scp_server_profiles.append(
                {
                    "name": getattr(item, "name", None),
                    "type": values.get("type"),
                    "ip": values.get("ip"),
                    "username": values.get("username"),
                    "upload_path": values.get("upload_path"),
                    "password_configured": bool(values.get("password_configured")),
                    "created": values.get("created"),
                    "updated": values.get("updated"),
                }
            )

    for key, rows in (
        ("tacacs_servers", tacacs_servers),
        ("system_global", system_global),
        ("system_dns", system_dns),
        ("system_ntp", system_ntp),
        ("system_password_policies", system_password_policies),
        ("snmp_sysinfo", snmp_sysinfo),
        ("snmp_users", snmp_users),
        ("syslog_settings", syslog_settings),
        ("scp_server_profiles", scp_server_profiles),
        ("source_inventory", inventory_rows),
    ):
        if rows:
            out[key] = rows

    return out
