"""VPN domain report projections consuming transformed VPN semantics."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from ..common.identity import report_scope_id


def project_vpn_tunnels(context) -> Iterable[dict[str, Any]]:
    vpn = context.transformations.vpn if context.transformations is not None else None
    tunnels = vpn.ipsec_tunnels if vpn is not None else ()
    for tunnel in tunnels:
        yield {
            "name": tunnel.name,
            "scope": report_scope_id(tunnel),
            "source_path": tunnel.source_path,
            "tunnel_interface": tunnel.tunnel_interface,
            "key_type": tunnel.key_type,
            "ike_gateways": tunnel.ike_gateways,
            "ipsec_crypto_profile": tunnel.ipsec_crypto_profile,
            "disabled": tunnel.disabled,
        }


def project_ike_gateways(context) -> Iterable[dict[str, Any]]:
    vpn = context.transformations.vpn if context.transformations is not None else None
    gateways = vpn.ike_gateways if vpn is not None else ()
    for gw in gateways:
        yield {
            "name": gw.name,
            "scope": report_scope_id(gw),
            "source_path": gw.source_path,
            "ike_version": gw.ike_version,
            "local_interface": gw.local_interface,
            "peer_address": gw.peer_address,
            "authentication_method": gw.authentication_method,
            "psk_configured": gw.psk_configured,
            "disabled": gw.disabled,
        }


__all__ = ["project_ike_gateways", "project_vpn_tunnels"]
