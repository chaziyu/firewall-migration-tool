"""PAN-OS IKE gateway semantic derivation."""

from __future__ import annotations

from .models import PANIKEGatewaySemantics


def derive_ike_gateways(gateways) -> tuple[PANIKEGatewaySemantics, ...]:
    return tuple(
        PANIKEGatewaySemantics(
            name=gw.name,
            source_scope=gw.scope,
            source_path=gw.source_path,
            ike_version=gw.ike_version,
            local_interface=gw.local_interface,
            peer_address_type=gw.peer_address_type,
            peer_address=gw.peer_address,
            authentication_method=gw.authentication_method,
            psk_configured=gw.pre_shared_key_configured,
            ikev1_crypto_profile=gw.ikev1_crypto_profile,
            ikev2_crypto_profile=gw.ikev2_crypto_profile,
            nat_traversal=gw.nat_traversal,
            disabled=gw.disabled,
        )
        for gw in gateways
    )


__all__ = ["derive_ike_gateways"]
