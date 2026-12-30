"""PAN-OS IPsec tunnel and proxy-ID semantic derivation."""

from __future__ import annotations

from .models import PANIPsecTunnelSemantics, PANProxyIDSemantics


def derive_ipsec_tunnels(tunnels) -> tuple[PANIPsecTunnelSemantics, ...]:
    return tuple(
        PANIPsecTunnelSemantics(
            name=tunnel.name,
            source_scope=tunnel.scope,
            source_path=tunnel.source_path,
            tunnel_interface=tunnel.tunnel_interface,
            key_type=tunnel.key_type,
            ike_gateways=tuple(tunnel.ike_gateways or ()),
            ipsec_crypto_profile=tunnel.ipsec_crypto_profile,
            proxy_ids=tuple(
                PANProxyIDSemantics(
                    name=pid.name,
                    address_family=pid.address_family,
                    local=pid.local,
                    remote=pid.remote,
                    protocol=pid.protocol or pid.protocol_number,
                    local_port=pid.local_port,
                    remote_port=pid.remote_port,
                )
                for pid in (tunnel.proxy_ids or ())
            ),
            disabled=tunnel.disabled,
            manual_key_configured=tunnel.manual_key_configured,
        )
        for tunnel in tunnels
    )


__all__ = ["derive_ipsec_tunnels"]
