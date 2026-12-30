"""IPsec and SSL VPN web report builders for FortiGate."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from ..derived import DerivedViews
from ..model.config import FortiGateConfig
from ..validation.index import ValidationIssueIndex
from ..vpn_inspector import build_fortigate_vpn_inspector
from ..transform.vpn.ssl_vpn import build_ssl_vpn_observations
from .shared import _messages, _review, _source_details, _source_rows


def build_vpn_sections(
    config: FortiGateConfig,
    derived: DerivedViews,
    issue_index: ValidationIssueIndex,
    *, version: str | None = None,
) -> dict[str, Any]:
    """Build IPsec, policy-based VPN, SSL-VPN, and VPN inspector sections."""
    vpn_topology = {(item.vdom, item.name): item for item in derived.topology.vpns}
    vpn_phase2 = {(item.vpn_type, item.vdom, item.name): item for item in derived.vpn.phase2}
    vpn_issues: dict[tuple[str, str, str], list[str]] = defaultdict(list)
    for issue in derived.vpn.issues:
        vpn_issues[(issue.vpn_type, issue.vdom, issue.phase2)].append(issue.message)

    vpn_tunnels = []
    for item in config.vpn.ipsec_phase1:
        top = vpn_topology.get((item.vdom, item.name))
        vpn_tunnels.append(
            {
                "name": item.name,
                "vdom": item.vdom,
                "interface": item.interface,
                "remote_gateway": item.remote_gw or item.remotegw_ddns,
                "ike_version": item.ike_version,
                "mode_cfg": item.mode_cfg,
                "eap": item.eap,
                "eap_identity": item.eap_identity,
                "xauthtype": item.xauthtype,
                "authusrgrp": item.authusrgrp,
                "ipv4_start_ip": item.ipv4_start_ip,
                "ipv4_end_ip": item.ipv4_end_ip,
                "ipv4_split_include": item.ipv4_split_include,
                "ipv4_split_exclude": item.ipv4_split_exclude,
                "dns_mode": item.dns_mode,
                "npu_offload": item.npu_offload,
                "peertype": item.peertype,
                "net_device": item.net_device,
                "transport": item.transport,
                "type": item.type,
                "proposal": list(item.proposal),
                "aggregate": top.aggregate if top else None,
                "physical_interfaces": list(top.physical_interfaces) if top else [],
                "topology_path": list(top.path) if top else [],
                "review": _review(
                    top.issues if top else (),
                    _messages(
                        issue_index,
                        vdom=item.vdom,
                        names=(item.name,),
                        domains=("ipsec_phase1", "vpn_topology"),
                    ),
                ),
            }
        )

    vpn_phase2_rows = []
    for item in config.vpn.ipsec_phase2:
        normalized = vpn_phase2.get(("route-based", item.vdom, item.name))
        vpn_phase2_rows.append(
            {
                "name": item.name,
                "vdom": item.vdom,
                "phase1": item.phase1name,
                "proposal": list(item.proposal),
                "keepalive": item.keepalive,
                "auto_negotiate": item.auto_negotiate,
                "pfs": item.pfs,
                "dh_groups": list(item.dhgrp) if item.dhgrp is not None else None,
                "source_range": (normalized.source_range or list(normalized.source_ranges) or None) if normalized else None,
                "destination_range": (normalized.destination_range or list(normalized.destination_ranges) or None) if normalized else None,
                "source_range6": (normalized.source_range6 or list(normalized.source_ranges6) or None) if normalized else None,
                "destination_range6": (normalized.destination_range6 or list(normalized.destination_ranges6) or None) if normalized else None,
                "review": _review(
                    vpn_issues[("route-based", item.vdom, item.name)],
                    _messages(
                        issue_index,
                        vdom=item.vdom,
                        names=(item.name,),
                        domains=("vpn_phase2",),
                    ),
                ),
            }
        )

    policy_vpn_phase2_rows = []
    for item in config.vpn.ipsec_policy_phase2:
        normalized = vpn_phase2.get(("policy-based", item.vdom, item.name))
        policy_vpn_phase2_rows.append(
            {
                "name": item.name,
                "vdom": item.vdom,
                "phase1": item.phase1name,
                "proposal": list(item.proposal),
                "pfs": item.pfs,
                "dh_groups": list(item.dhgrp) if item.dhgrp is not None else None,
                "source_range": (normalized.source_range or list(normalized.source_ranges) or None) if normalized else None,
                "destination_range": (normalized.destination_range or list(normalized.destination_ranges) or None) if normalized else None,
                "source_range6": (normalized.source_range6 or list(normalized.source_ranges6) or None) if normalized else None,
                "destination_range6": (normalized.destination_range6 or list(normalized.destination_ranges6) or None) if normalized else None,
                "review": _review(
                    vpn_issues[("policy-based", item.vdom, item.name)],
                    _messages(issue_index, vdom=item.vdom, names=(item.name,), domains=("ipsec_policy_phase2",)),
                ),
            }
        )

    policy_vpn_phase1_rows = [
        {
            "name": item.name,
            "vdom": item.vdom,
            "remote_gateway": item.remote_gw or item.remotegw_ddns,
            "ike_version": item.ike_version,
            "authentication_method": item.authmethod,
            "psk_configured": item.psk_configured,
            "review": _review(
                _messages(issue_index, vdom=item.vdom, names=(item.name,), domains=("ipsec_policy_phase1",))
            ),
        }
        for item in config.vpn.ipsec_policy_phase1
    ]

    ssl_vpn_realms = [
        {
            "url_path": item.url_path,
            "vdom": item.vdom,
            "login_page_configured": bool(item.login_page),
            "login_page_length": len(item.login_page or ""),
            "radius_server": item.radius_server,
            "radius_port": item.radius_port,
            "virtual_host": item.virtual_host,
            "review": None,
        }
        for item in config.vpn.ssl_vpn_realms
    ]
    ssl_vpn_bookmarks = [
        {
            "owner_type": owner_type,
            "owner_name": owner.owner_name,
            "name": bookmark.name,
            "apptype": bookmark.apptype,
            "url": bookmark.url,
            "host": bookmark.host,
            "logon_password_configured": bookmark.logon_password_configured,
            "sso_password_configured": bookmark.sso_password_configured,
            "vdom": owner.vdom,
        }
        for owner_type, owners in (
            ("user", config.vpn.ssl_vpn_user_bookmarks),
            ("group", config.vpn.ssl_vpn_user_group_bookmarks),
        )
        for owner in owners
        for bookmark in owner.bookmarks
    ]

    settings_analysis, portal_analysis = build_ssl_vpn_observations(
        config, version, context=derived.transformation_context,
    )
    sections = {
        "system_ike": [_source_details(item) for item in config.vpn.ike_settings],
        "vpn_inspector": build_fortigate_vpn_inspector(config, derived),
        "vpn_tunnels": vpn_tunnels,
        "vpn_phase2": vpn_phase2_rows,
        "policy_vpn_phase1": policy_vpn_phase1_rows,
        "policy_vpn_phase2": policy_vpn_phase2_rows,
        "ssl_vpn_realms": ssl_vpn_realms,
        "ssl_vpn_bookmarks": ssl_vpn_bookmarks,
        "ssl_vpn_settings": _source_rows(
            config.vpn.ssl_vpn_settings,
            (
                "vdom", "status", "source_interface", "source_address",
                "source_address6", "tunnel_ip_pools", "tunnel_ipv6_pools", "default_portal", "port", "servercert",
                "dns_server1", "dns_server2", "ssl_min_proto_ver", "ssl_max_proto_ver", "auth_timeout",
                "idle_timeout", "login_attempt_limit", "login_block_time", "login_timeout",
                "reqclientcert", "banned_cipher", "authentication_rules",
            ),
        ),
        "ssl_vpn_portals": _source_rows(
            config.vpn.ssl_vpn_portals,
            (
                "name", "vdom", "tunnel_mode", "ipv6_tunnel_mode", "ip_pools", "ipv6_pools", "web_mode",
                "split_tunneling", "split_tunneling_routing_address", "ipv6_split_tunneling",
                "ipv6_split_tunneling_routing_address", "limit_user_logins", "forticlient_download",
                "host_check", "host_check_policy", "dns_server1", "dns_server2",
            ),
        ),
        "ssl_vpn_clients": _source_rows(
            config.vpn.ssl_vpn_clients,
            (
                "name", "vdom", "interface", "server", "port", "user", "peer", "realm", "certificate",
                "psk_configured", "source_ip", "ipv4_subnets", "ipv6_subnets", "distance", "priority",
                "class_id", "status", "comment",
            ),
        ),
        "ssl_vpn_host_check_software": _source_rows(
            config.vpn.ssl_vpn_host_check_software,
            ("name", "vdom", "os_type", "type", "version", "guid", "check_items"),
        ),
    }

    for rows, analysis in ((sections["ssl_vpn_settings"], settings_analysis), (sections["ssl_vpn_portals"], portal_analysis)):
        for row, observation in zip(rows, analysis, strict=True):
            row.update(observation)
    return sections
