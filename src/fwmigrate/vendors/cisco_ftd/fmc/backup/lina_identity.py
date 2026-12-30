"""Extract redacted FTD CLI identity, AAA server & group-policy evidence.

Strictly allowlists safe fields and drops all passwords, hashes, and shared keys,
retaining only presence flags (`password_configured`, `secret_configured`).
"""
from __future__ import annotations

import re
from hashlib import sha256
from typing import Any

from ...model import (
    CiscoFTDGroupPolicy,
    CiscoFTDLocalRealmUser,
    CiscoFTDManagementSetting,
    CiscoFTDReference,
)
from .provenance import lina_source_provenance
from .lina_vpn import VpnClauses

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


def _record_local_user(config, seen_users: set[str], name: str, rest: str, line_no: int, member: str | None) -> None:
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
    if member:
        attrs.update(lina_source_provenance(
            config, member=member, source_path="lina/identity/users",
            resource_kind="local-realm-user", line_start=line_no,
        ))
    config.local_realm_users.append(CiscoFTDLocalRealmUser(
        name=name,
        username=name,
        source_id=f"ftd-cli:user:{name}",
        source_plane="fmc-backup-lina",
        password_configured=bool(_PASSWORD_KW.search(rest)),
        source_attributes=attrs,
    ))


def _flush_aaa_servers(config, servers: dict[str, dict[str, Any]], member: str | None) -> None:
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
                **(lina_source_provenance(
                    config, member=member, source_path="lina/identity/aaa-servers",
                    resource_kind="aaa-server", line_start=info["line"],
                ) if member and info.get("line") else {}),
            },
        ))


def _flush_group_policies(config, policies: dict[str, dict[str, Any]], member: str | None) -> None:
    existing = {gp.source_id for gp in config.group_policies if gp.source_plane == "fmc-backup-lina"}
    member_key = sha256(member.encode("utf-8")).hexdigest()[:16] + ":" if member else ""
    for name, info in policies.items():
        source_id = f"ftd-cli:{member_key}group-policy:{name}"
        if source_id in existing:
            continue
        existing.add(source_id)
        pools = [
            CiscoFTDReference(name=pool, source_type="AddressPool")
            for pool in (info.get("address_pools") or ())
        ]
        config.group_policies.append(CiscoFTDGroupPolicy(
            name=name,
            source_id=source_id,
            source_plane="fmc-backup-lina",
            source_context=member,
            protocols=info.get("protocols") or None,
            dns_servers=info.get("dns_servers") or None,
            wins_servers=info.get("wins_servers") or None,
            domain_name=info.get("domain_name"),
            split_dns=info.get("split_dns"),
            address_pools=pools or None,
            split_tunnel_policy=info.get("split_tunnel_policy"),
            split_tunnel_acl=(CiscoFTDReference(name=info["split_networks"], source_type="AccessList")
                              if info.get("split_networks") else None),
            session_settings=info.get("session_settings") or None,
            connection_settings=({**({"is_internal": info["kind"] == "internal"}
                                      if info.get("kind") in {"internal", "external"} else {}),
                                  **({"ipv6_split_tunnel_policy": info["ipv6_split_tunnel_policy"]}
                                     if "ipv6_split_tunnel_policy" in info else {}),
                                  **({"vpn_filter": info["vpn_filter"]} if "vpn_filter" in info else {})} or None),
            explicit_fields=sorted(info["explicit_fields"]),
            source_attributes={
                "source_plane": "ftd_archived_cli",
                "origin": "lina_cli.group-policy",
                "policy_kind": info.get("kind"),
                "source_line_number": info["line"],
                "backup_member": member,
                "backup_source_verified": False,
                **(lina_source_provenance(
                    config, member=member, source_path="lina/identity/group-policies",
                    resource_kind="group-policy", line_start=info["line"],
                ) if member else {}),
            },
        ))


def _apply_group_policy_setting(info, row):
    field = row["field"]
    values = row.get("values") or row.get("value", "").split()
    if not values:
        return
    info["explicit_fields"].add(field)
    if field in {"dns-server", "wins-server"} and values[0] == "value":
        info["dns_servers" if field == "dns-server" else "wins_servers"].extend(values[1:])
    elif field == "vpn-tunnel-protocol":
        info["protocols"] = values
    elif field == "default-domain" and values[0] == "value" and len(values) == 2:
        info["domain_name"] = values[1]
    elif field == "address-pools" and values[0] == "value":
        info["address_pools"].extend(values[1:])
    elif field == "address-pools value":
        info["address_pools"].extend(values)
    elif field in {"vpn-idle-timeout", "vpn-session-timeout"} and len(values) == 1:
        info["session_settings"][field.replace("-", "_")] = values[0]
    elif field == "split-tunnel-policy" and len(values) == 1:
        info["split_tunnel_policy"] = values[0]
    elif field == "ipv6-split-tunnel-policy" and len(values) == 1:
        info["ipv6_split_tunnel_policy"] = values[0]
    elif field == "split-dns":
        info["split_dns"] = values[1:] if values[0] == "value" else []
    elif field in {"split-tunnel-network-list", "vpn-filter"} and len(values) == 2 and values[0] == "value":
        info["split_networks" if field.startswith("split-") else "vpn_filter"] = values[1]
    elif field in {"split-tunnel-network-list value", "vpn-filter value"} and len(values) == 1:
        info["split_networks" if field.startswith("split-") else "vpn_filter"] = values[0]


def add_lina_identity(config, text: str, member: str | None = None) -> dict[str, int]:
    """Parse redacted username, aaa-server, and group-policy statements from CLI text."""
    seen_users: set[str] = {
        (u.username or u.name or "").casefold() for u in config.local_realm_users
    }
    aaa_servers: dict[str, dict[str, Any]] = {}
    group_policies: dict[str, dict[str, Any]] = {}
    current_aaa: str | None = None
    vpn = VpnClauses()
    user_count_before = len(config.local_realm_users)

    for line_no, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if stripped.startswith("!"):
            vpn.read(stripped, bool(raw[:1].isspace()))
            current_aaa = None
            continue
        if not stripped:
            continue
        indented = bool(raw[:1].isspace())
        expanded = raw.expandtabs(8)
        record = vpn.read(stripped, indented, indent=len(expanded) - len(expanded.lstrip()))
        if not indented:
            current_aaa = None
            if (match := _USERNAME.fullmatch(stripped)):
                _record_local_user(config, seen_users, match[1], match[2], line_no, member)
            elif (match := _AAA_PROTO.fullmatch(stripped)):
                info = aaa_servers.setdefault(match[1], {"protocol": match[2].lower(), "hosts": [],
                                                         "attributes": {}, "secret_configured": False, "line": line_no})
                info["protocol"] = match[2].lower()
            elif (match := _AAA_HOST.fullmatch(stripped)):
                current_aaa = match[1]
                info = aaa_servers.setdefault(current_aaa, {"protocol": None, "hosts": [],
                                                            "attributes": {}, "secret_configured": False, "line": line_no})
                host_label = f"{match[3]} ({match[2]})" if match[2] else match[3]
                if host_label not in info["hosts"]:
                    info["hosts"].append(host_label)
            elif (match := _GROUP_POLICY.fullmatch(stripped)):
                info = group_policies.setdefault(
                    match[1],
                    {"kind": None, "line": line_no, "protocols": [], "dns_servers": [], "wins_servers": [], "address_pools": [], "session_settings": {}, "explicit_fields": set()},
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
        elif (record and record["kind"] in {"group-policy-setting", "group-policy-clause"}
              and record["name"] in group_policies and record.get("section") == "attributes"):
            _apply_group_policy_setting(group_policies[record["name"]], record)

    _flush_aaa_servers(config, aaa_servers, member)
    _flush_group_policies(config, group_policies, member)
    summary = {
        "local_users": len(config.local_realm_users) - user_count_before,
        "aaa_servers": len(aaa_servers),
        "group_policies": len(group_policies),
    }
    config.source_metadata["lina_identity_evidence"] = summary
    return summary
