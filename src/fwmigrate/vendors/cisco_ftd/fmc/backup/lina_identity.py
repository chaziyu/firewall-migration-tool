"""Extract redacted FTD CLI identity, AAA server & group-policy evidence.

Strictly allowlists safe fields and drops all passwords, hashes, and shared keys,
retaining only presence flags (`password_configured`, `secret_configured`).
"""
from __future__ import annotations

import re
from typing import Any

from ...model import (
    CiscoFTDGroupPolicy,
    CiscoFTDLocalRealmUser,
    CiscoFTDManagementSetting,
    CiscoFTDReference,
)

_NAME = r"[A-Za-z0-9_.:/@+-]{1,128}"
_USERNAME = re.compile(rf"^username\s+({_NAME})\b(.*)$", re.I)
_AAA_PROTO = re.compile(rf"^aaa-server\s+({_NAME})\s+protocol\s+([A-Za-z0-9_-]{{1,32}})$", re.I)
_AAA_HOST = re.compile(rf"^aaa-server\s+({_NAME})\s+(?:\(({_NAME})\)\s+)?host\s+(\S+)$", re.I)
_GROUP_POLICY = re.compile(rf"^group-policy\s+({_NAME})(?:\s+(internal|external|attributes))?$", re.I)
_PRIVILEGE = re.compile(r"\bprivilege\s+([0-9]{1,2})\b", re.I)
_PASSWORD_KW = re.compile(r"\bpassword\b", re.I)
_SECRET_CHILD_KW = re.compile(
    r"^(ldap-login-password|key|secret|shared-secret|bind-password|password)\b",
    re.I,
)
_SAFE_AAA_CHILD = re.compile(
    r"^(server-port|timeout|ldap-base-dn|ldap-group-base-dn|ldap-scope|ldap-naming-attribute|ldap-login-dn)\s+(.+)$",
    re.I,
)


def _record_local_user(config, seen_users: set[str], name: str, rest: str, line_no: int) -> None:
    key = name.casefold()
    if key in seen_users:
        return
    seen_users.add(key)
    priv_match = _PRIVILEGE.search(rest)
    attrs: dict[str, Any] = {
        "source_plane": "ftd_archived_cli",
        "line_number": line_no,
        "encrypted": bool(re.search(r"\bencrypted\b", rest, re.I)),
    }
    if priv_match:
        attrs["privilege"] = int(priv_match[1])
    config.local_realm_users.append(CiscoFTDLocalRealmUser(
        name=name,
        username=name,
        source_id=f"ftd-cli:user:{name}",
        source_plane="fmc-backup-lina",
        password_configured=bool(_PASSWORD_KW.search(rest)),
        source_attributes=attrs,
    ))


def _flush_aaa_servers(config, servers: dict[str, dict[str, Any]]) -> None:
    for name, info in servers.items():
        values = []
        if info.get("protocol"):
            values.append(f"protocol={info['protocol']}")
        for host in info.get("hosts") or ():
            values.append(f"host={host}")
        for key, val in (info.get("attributes") or {}).items():
            values.append(f"{key}={val}")
        if info.get("secret_configured"):
            values.append("secret_configured=true")
        config.management_settings.append(CiscoFTDManagementSetting(
            name=name,
            setting="aaa-server",
            values=values,
            source_id=f"ftd-cli:aaa-server:{name}",
            source_plane="fmc-backup-lina",
            source_attributes={
                "source_plane": "ftd_archived_cli",
                "origin": "lina_cli.aaa-server",
                "protocol": info.get("protocol"),
                "hosts": info.get("hosts") or [],
                "secret_configured": bool(info.get("secret_configured")),
                **{k: v for k, v in (info.get("attributes") or {}).items()},
            },
        ))


def _flush_group_policies(config, policies: dict[str, dict[str, Any]]) -> None:
    existing = {(gp.name or "").casefold() for gp in config.group_policies if gp.name}
    for name, info in policies.items():
        if name.casefold() in existing:
            continue
        existing.add(name.casefold())
        pools = [
            CiscoFTDReference(name=pool, source_type="AddressPool")
            for pool in (info.get("address_pools") or ())
        ]
        config.group_policies.append(CiscoFTDGroupPolicy(
            name=name,
            source_id=f"ftd-cli:group-policy:{name}",
            source_plane="fmc-backup-lina",
            protocols=info.get("protocols") or None,
            dns_servers=info.get("dns_servers") or None,
            wins_servers=info.get("wins_servers") or None,
            domain_name=info.get("domain_name"),
            address_pools=pools or None,
            session_settings=info.get("session_settings") or None,
            source_attributes={
                "source_plane": "ftd_archived_cli",
                "origin": "lina_cli.group-policy",
                "policy_kind": info.get("kind"),
            },
        ))


def add_lina_identity(config, text: str) -> dict[str, int]:
    """Parse redacted username, aaa-server, and group-policy statements from CLI text."""
    seen_users: set[str] = {
        (u.username or u.name or "").casefold() for u in config.local_realm_users
    }
    aaa_servers: dict[str, dict[str, Any]] = {}
    group_policies: dict[str, dict[str, Any]] = {}
    current_aaa: str | None = None
    current_gp: str | None = None
    user_count_before = len(config.local_realm_users)

    for line_no, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("!"):
            continue
        indented = bool(raw[:1].isspace())
        if not indented:
            current_aaa = None
            current_gp = None
            if (match := _USERNAME.fullmatch(stripped)):
                _record_local_user(config, seen_users, match[1], match[2], line_no)
            elif (match := _AAA_PROTO.fullmatch(stripped)):
                info = aaa_servers.setdefault(match[1], {"protocol": match[2].lower(), "hosts": [], "attributes": {}, "secret_configured": False})
                info["protocol"] = match[2].lower()
            elif (match := _AAA_HOST.fullmatch(stripped)):
                current_aaa = match[1]
                info = aaa_servers.setdefault(current_aaa, {"protocol": None, "hosts": [], "attributes": {}, "secret_configured": False})
                host_label = f"{match[3]} ({match[2]})" if match[2] else match[3]
                if host_label not in info["hosts"]:
                    info["hosts"].append(host_label)
            elif (match := _GROUP_POLICY.fullmatch(stripped)):
                current_gp = match[1]
                info = group_policies.setdefault(
                    current_gp,
                    {"kind": (match[2] or "").lower() or None, "protocols": [], "dns_servers": [], "wins_servers": [], "address_pools": [], "session_settings": {}},
                )
                if match[2] and match[2].lower() in {"internal", "external"}:
                    info["kind"] = match[2].lower()
            continue

        if current_aaa and current_aaa in aaa_servers:
            info = aaa_servers[current_aaa]
            if _SECRET_CHILD_KW.match(stripped):
                info["secret_configured"] = True
            elif (cm := _SAFE_AAA_CHILD.fullmatch(stripped)):
                info["attributes"][cm[1].lower().replace("-", "_")] = cm[2].strip()[:128]
        elif current_gp and current_gp in group_policies:
            info = group_policies[current_gp]
            low = stripped.lower()
            if low.startswith("dns-server value "):
                info["dns_servers"].extend(stripped.split()[2:])
            elif low.startswith("wins-server value "):
                info["wins_servers"].extend(stripped.split()[2:])
            elif low.startswith("vpn-tunnel-protocol "):
                info["protocols"] = stripped.split()[1:]
            elif low.startswith("default-domain value "):
                parts = stripped.split(None, 2)
                if len(parts) == 3:
                    info["domain_name"] = parts[2][:128]
            elif low.startswith("address-pools value "):
                info["address_pools"].extend(stripped.split()[2:])
            elif low.startswith(("vpn-idle-timeout ", "vpn-session-timeout ")):
                parts = stripped.split(None, 1)
                if len(parts) == 2 and parts[1].lower() != "alert-interval":
                    info["session_settings"][parts[0].lower().replace("-", "_")] = parts[1][:32]

    _flush_aaa_servers(config, aaa_servers)
    _flush_group_policies(config, group_policies)
    summary = {
        "local_users": len(config.local_realm_users) - user_count_before,
        "aaa_servers": len(aaa_servers),
        "group_policies": len(group_policies),
    }
    config.source_metadata["lina_identity_evidence"] = summary
    return summary
