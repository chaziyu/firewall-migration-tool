"""VPN domain validation rules (IKE, IPsec, proxy IDs, GlobalProtect)."""

from __future__ import annotations

from ..collector import PANValidationCollector
from ..common.constraints import validate_ports
from ..common.identity import check_duplicate_names
from ..context import PANValidationContext


def validate_vpn(context: PANValidationContext, collector: PANValidationCollector) -> None:
    vpn = context.config.vpn
    for family, items in (
        ("ike-gateway", vpn.ike_gateways),
        ("ike-crypto-profile", vpn.ike_crypto_profiles),
        ("ipsec-crypto-profile", vpn.ipsec_crypto_profiles),
        ("ipsec-tunnel", vpn.ipsec_tunnels),
        ("globalprotect-portal", vpn.globalprotect_portals),
        ("globalprotect-gateway", vpn.globalprotect_gateways),
    ):
        check_duplicate_names(collector, family, items)

    for tunnel in vpn.ipsec_tunnels:
        for proxy in tunnel.proxy_ids or ():
            for field in ("local_port", "remote_port"):
                port = getattr(proxy, field)
                if port and not validate_ports(port, minimum=0):
                    collector.add(
                        "error",
                        "ipsec-tunnel",
                        f"malformed proxy {field.replace('_', '-')} expression: {port!r}",
                        tunnel,
                        field,
                        code="PAN_INVALID_PORT_RANGE",
                        evidence=port,
                    )


__all__ = ["validate_vpn"]
