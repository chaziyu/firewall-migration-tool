"""FortiGate Excel row builders (vpn)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Iterator, Sequence


from ...reporting.vpn import credential_presence
from ..excel_common import (
    _add_analysis_status,
    _additional_settings,
    _model_rows,
    _overlay_safe_raw,
)

if TYPE_CHECKING:
    from ..excel import _ExcelContext


def _vpn_phase1_rows(
    context: _ExcelContext,
    headers: Sequence[str],
) -> Iterator[dict[str, Any]]:
    topology = {
        (item.vdom, item.name): item
        for item in context.derived.topology.vpns
    }

    for item in context.config.vpn.ipsec_phase1:
        top = topology.get(
            (item.vdom, item.name)
        )

        row = {
            "Name": item.name,
            "Local Interface": item.interface,
            "Remote Gateway IPv4": item.remote_gw,
            "Remote Gateway DDNS": item.remotegw_ddns,
            "Type": item.type,
            "IKE Version": item.ike_version,
            "Mode Config": item.mode_cfg,
            "EAP": item.eap,
            "EAP Identity": item.eap_identity,
            "XAuth Type": item.xauthtype,
            "Authentication Group": item.authusrgrp,
            "IPv4 Pool Start": item.ipv4_start_ip,
            "IPv4 Pool End": item.ipv4_end_ip,
            "IPv4 Split Include": item.ipv4_split_include,
            "IPv4 Split Exclude": item.ipv4_split_exclude,
            "DNS Mode": item.dns_mode,
            "NPU Offload": item.npu_offload,
            "Peer Type": item.peertype, "Net Device": item.net_device, "IKE Transport": item.transport,
            "IKE Mode": item.mode,
            "Authentication Method": item.authmethod,
            "Remote Authentication Method": item.authmethod_remote,
            "PSK Configured": credential_presence(item.psk_configured),
            "PPK Secret Configured": credential_presence(item.ppk_secret_configured),
            "Auth Password Configured": credential_presence(item.auth_password_configured),
            "Group Authentication Secret Configured": credential_presence(item.group_authentication_secret_configured),
            "Phase 1 Proposal": item.proposal,
            "Phase 1 DH Groups": item.dhgrp,
            "Key Lifetime (Seconds)": item.keylife,
            "NAT Traversal": item.nattraversal,
            "DPD Mode": item.dpd,
            "DPD Retry Count": item.dpd_retrycount,
            "DPD Retry Interval": item.dpd_retryinterval,
            "Local Gateway": item.local_gw,
            "Local ID": item.localid,
            "Local ID Type": item.localid_type,
            "Peer ID": item.peerid,
            "Certificate": item.certificate,
            "Description": item.comments,
            "VDOM": item.vdom,
            "Aggregate": (
                top.aggregate
                if top
                else None
            ),
            "Attached Physical Interfaces": (
                list(top.physical_interfaces)
                if top
                else []
            ),
            "Topology Path": (
                list(top.path)
                if top
                else []
            ),
            "Topology Issues": (
                list(top.issues)
                if top
                else []
            ),
            "Source Explicit Fields": sorted(
                item.explicit_fields
            ),
            "Additional Settings": _additional_settings(item, sheet_name="VPN Phase 1"),
        }

        _add_analysis_status(
            row,
            context,
            vdom=item.vdom,
            names=(item.name,),
            domains=("ipsec_phase1", "vpn_topology"),
            extra_reasons=(
                top.issues
                if top
                else ()
            ),
        )

        _overlay_safe_raw(row, row["Additional Settings"], headers)

        yield row

def _policy_vpn_phase1_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    return _model_rows(
        context,
        context.config.vpn.ipsec_policy_phase1,
        headers,
        {
            "Name": "name",
            "Remote Gateway IPv4": "remote_gw",
            "Remote Gateway DDNS": "remotegw_ddns",
            "IKE Version": "ike_version",
            "IKE Mode": "mode",
            "Authentication Method": "authmethod",
            "Remote Authentication Method": "authmethod_remote",
            "PSK Configured": lambda item: credential_presence(item.psk_configured),
            "PPK Secret Configured": lambda item: credential_presence(item.ppk_secret_configured),
            "Auth Password Configured": lambda item: credential_presence(item.auth_password_configured),
            "Group Authentication Secret Configured": lambda item: credential_presence(item.group_authentication_secret_configured),
            "Phase 1 Proposal": "proposal",
            "Phase 1 DH Groups": "dhgrp",
            "Key Lifetime (Seconds)": "keylife",
            "NAT Traversal": "nattraversal",
            "DPD Mode": "dpd",
            "DPD Retry Count": "dpd_retrycount",
            "DPD Retry Interval": "dpd_retryinterval",
            "Local Gateway": "local_gw",
            "Local ID": "localid",
            "Peer ID": "peerid",
            "Certificate": "certificate",
            "Description": "comments",
            "VDOM": "vdom",
        },
        domains=("ipsec_policy_phase1",),
    )

def _vpn_phase2_rows(
    context: _ExcelContext,
    headers: Sequence[str],
) -> Iterator[dict[str, Any]]:
    normalized = {
        (item.vpn_type, item.vdom, item.name): item
        for item in context.derived.vpn.phase2
    }

    for item in context.config.vpn.ipsec_phase2:
        norm = normalized.get(
            ("route-based", item.vdom, item.name)
        )

        row = {
            "Name": item.name,
            "Phase 1": item.phase1name,
            "Proposal": item.proposal,
            "PFS": item.pfs,
            "DH Groups": item.dhgrp,
            "Key Lifetime Seconds": item.keylifeseconds,
            "Key Lifetime KB": item.keylifekbs,
            "Source Range": (
                (norm.source_range or ", ".join(norm.source_ranges) or None)
                if norm
                else None
            ),
            "Destination Range": (
                (norm.destination_range or ", ".join(norm.destination_ranges) or None)
                if norm
                else None
            ),
            "Source Range IPv6": (norm.source_range6 or ", ".join(norm.source_ranges6) or None) if norm else None,
            "Destination Range IPv6": (norm.destination_range6 or ", ".join(norm.destination_ranges6) or None) if norm else None,
            "Protocol": item.protocol,
            "Source Port": item.src_port,
            "Destination Port": item.dst_port,
            "Keepalive": item.keepalive,
            "Auto Negotiate": item.auto_negotiate,
            "VDOM": item.vdom,
            "Comments": item.comments,
            "Source Explicit Fields": sorted(
                item.explicit_fields
            ),
            "Additional Settings": _additional_settings(item, sheet_name="VPN Phase 2"),
        }

        _add_analysis_status(
            row,
            context,
            vdom=item.vdom,
            names=(item.name,),
            domains=("vpn_phase2",),
        )

        _overlay_safe_raw(row, row["Additional Settings"], headers)

        yield row

def _policy_vpn_phase2_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    normalized = {(item.vpn_type, item.vdom, item.name): item for item in context.derived.vpn.phase2}
    for item in context.config.vpn.ipsec_policy_phase2:
        norm = normalized.get(("policy-based", item.vdom, item.name))
        row = {
            "Name": item.name, "Phase 1": item.phase1name, "Proposal": item.proposal,
            "PFS": item.pfs, "DH Groups": item.dhgrp, "Key Lifetime Seconds": item.keylifeseconds,
            "Key Lifetime KB": item.keylifekbs, "Source Range": (norm.source_range or ", ".join(norm.source_ranges) or None) if norm else None,
            "Destination Range": (norm.destination_range or ", ".join(norm.destination_ranges) or None) if norm else None,
            "Source Range IPv6": (norm.source_range6 or ", ".join(norm.source_ranges6) or None) if norm else None,
            "Destination Range IPv6": (norm.destination_range6 or ", ".join(norm.destination_ranges6) or None) if norm else None,
            "Protocol": item.protocol, "Source Port": item.src_port, "Destination Port": item.dst_port,
            "Auto Negotiate": item.auto_negotiate, "Comments": item.comments, "VDOM": item.vdom,
            "Source Explicit Fields": sorted(item.explicit_fields),
            "Additional Settings": _additional_settings(item, sheet_name="Policy IPsec Phase 2"),
        }
        _add_analysis_status(row, context, vdom=item.vdom, names=(item.name,), domains=("ipsec_policy_phase2",))
        _overlay_safe_raw(row, row["Additional Settings"], headers)
        yield row
    return

def _ssl_settings_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    from ...transform.vpn.ssl_vpn import build_ssl_vpn_observations

    analysis, _ = build_ssl_vpn_observations(
        context.config, context.extracted.source_metadata.fortios_version,
        context=context.derived.transformation_context,
    )
    rows = _model_rows(
        context,
        context.config.vpn.ssl_vpn_settings,
        headers,
        {
            "Status": "status",
            "Minimum Protocol": "ssl_min_proto_ver",
            "Maximum Protocol": "ssl_max_proto_ver",
            "Authentication Timeout": "auth_timeout",
            "Login Attempt Limit": "login_attempt_limit",
            "Login Block Time": "login_block_time",
            "Login Timeout": "login_timeout",
            "Client Certificate Required": "reqclientcert",
            "Banned Ciphers": "banned_cipher",
            "Idle Timeout": "idle_timeout",
            "Port": "port",
            "DNS Server 1": "dns_server1",
            "DNS Server 2": "dns_server2",
            "Server Certificate": "servercert",
            "Source Interfaces": "source_interface",
            "Source Addresses": "source_address",
            "Tunnel IP Pools": "tunnel_ip_pools",
            "Default Portal": "default_portal",
            "VDOM": "vdom",
        },
        domains=('ssl_settings',),
    )
    for row, observation in zip(rows, analysis, strict=True):
        row.update({"Configuration Readiness": observation["configuration_readiness"],
                    "Authentication Rule Count": observation["authentication_rule_count"],
                    "Portal Count": observation["portal_count"],
                    "SSL Ingress Policy Count": observation["direct_ssl_policy_count"],
                    "SSL Ingress Policy IDs": observation["direct_ssl_policy_ids"],
                    "Resolved IPv4 Pools": observation["resolved_ip_pools"],
                    "Resolved IPv6 Pools": observation["resolved_ipv6_pools"],
                    "Configuration Observations": observation["configuration_observations"],
                    "Documented Defaults": observation["documented_defaults"],
                    "Default Reference": observation["default_reference"],
                    "Authentication Portal Bindings": observation["authentication_portal_bindings"]})
        yield row

def _ssl_realm_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    rows = list(_model_rows(context, context.config.vpn.ssl_vpn_realms, headers, {
        "URL Path": "url_path",
        "Login Page Configured": lambda item: bool(item.login_page),
        "Login Page Length": lambda item: len(item.login_page or ""),
        "Maximum Concurrent Users": "max_concurrent_user",
        "NAS IP": "nas_ip", "RADIUS Port": "radius_port", "RADIUS Server": "radius_server",
        "Virtual Host": "virtual_host", "Virtual Host Only": "virtual_host_only",
        "Virtual Host Server Certificate": "virtual_host_server_cert", "VDOM": "vdom",
    }, domains=("ssl_vpn_realm",)))
    for row in rows:
        settings = row.get("Additional Settings")
        if isinstance(settings, dict):
            settings.pop("login_page", None)
    return rows

def _ssl_client_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    return _model_rows(context, context.config.vpn.ssl_vpn_clients, headers, {
        "Name": "name", "Certificate": "certificate", "Class ID": "class_id", "Comment": "comment",
        "Distance": "distance", "Interface": "interface", "IPv4 Subnets": "ipv4_subnets",
        "IPv6 Subnets": "ipv6_subnets", "Peer": "peer", "Port": "port", "Priority": "priority",
        "PSK Configured": lambda item: credential_presence(item.psk_configured),
        "Realm": "realm", "Server": "server", "Source IP": "source_ip", "Status": "status",
        "User": "user", "VDOM": "vdom",
    }, domains=("ssl_vpn_client",))

def _ssl_portal_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    from ...transform.vpn.ssl_vpn import build_ssl_vpn_observations

    _, analysis = build_ssl_vpn_observations(
        context.config, context.extracted.source_metadata.fortios_version,
        context=context.derived.transformation_context,
    )
    rows = _model_rows(
        context,
        context.config.vpn.ssl_vpn_portals,
        headers,
        {
            "Name": "name",
            "Tunnel Mode": "tunnel_mode",
            "IPv6 Tunnel Mode": "ipv6_tunnel_mode",
            "IP Pools": "ip_pools",
            "IPv6 Pools": "ipv6_pools",
            "Split Tunneling": "split_tunneling",
            "Limit User Logins": "limit_user_logins",
            "Web Mode": "web_mode",
            "DNS Server 1": "dns_server1",
            "DNS Server 2": "dns_server2",
            "FortiClient Download": "forticlient_download",
            "Split Tunneling Routing Addresses": "split_tunneling_routing_address",
            "IPv6 Split Tunneling": "ipv6_split_tunneling",
            "IPv6 Split Routing Addresses": "ipv6_split_tunneling_routing_address",
            "VDOM": "vdom",
        },
        domains=('ssl_vpn_portal',),
    )
    for row, observation in zip(rows, analysis, strict=True):
        row.update({"Resolved IPv4 Pools": observation["resolved_ip_pools"],
                    "Resolved IPv6 Pools": observation["resolved_ipv6_pools"],
                    "Effective Split Tunneling": observation["split_tunneling_effective"],
                    "Split Route Mode": observation["split_route_mode"],
                    "Default Reference": observation["default_reference"]})
        yield row

def _ssl_auth_rule_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for settings in context.config.vpn.ssl_vpn_settings:
        for item in settings.authentication_rules:
            row = {
                "ID": item.id,
                "Auth": item.auth,
                "Cipher": item.cipher,
                "Client Certificate": item.client_cert,
                "Realm": item.realm,
                "Source Interfaces": item.source_interface,
                "Source Addresses": item.source_address,
                "Source Address Negate": item.source_address_negate,
                "Users": item.users,
                "User Peer": item.user_peer,
                "Groups": item.groups,
                "Portal": item.portal,
                "VDOM": settings.vdom,
                "Extraction Status": "EXTRACTED",
                "Manual Review": "No",
                "Additional Settings": _additional_settings(item, sheet_name="SSL VPN Authentication Rules"),
            }
            _overlay_safe_raw(row, row["Additional Settings"], headers)
            _add_analysis_status(row, context, vdom=settings.vdom, names=(item.id, item.portal))
            yield row

def _ike_settings_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for item in context.config.vpn.ike_settings:
        yield {
            "DH Keypair Cache": item.dh_keypair_cache, "DH Keypair Count": item.dh_keypair_count,
            "DH Keypair Throttle": item.dh_keypair_throttle, "DH Mode": item.dh_mode,
            "DH Multiprocess": item.dh_multiprocess, "DH Worker Count": item.dh_worker_count,
            "Embryonic Limit": item.embryonic_limit,
            "DH Groups": [group.model_dump(mode="json") for group in item.dh_groups],
            "Additional Settings": _additional_settings(item),
        }
