"""VPN domain reference collection (IPsec, IKE, GlobalProtect)."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from ..index import ReferenceIndex
from ..models import PANReferenceResolution
from ..resolver import resolve_interface_reference, resolve_reference


def collect_vpn_references(
    config: PANOSConfig,
    index: ReferenceIndex,
    result: list[PANReferenceResolution],
) -> None:
    present_families = index.present_families

    for tunnel in config.vpn.ipsec_tunnels:
        if tunnel.tunnel_interface:
            result.append(resolve_interface_reference(index, tunnel, "tunnel_interface", tunnel.tunnel_interface, owner_family="ipsec-tunnel"))
        if tunnel.key_type == "manual" and tunnel.manual_key_interface:
            result.append(resolve_interface_reference(index, tunnel, "manual_key_interface", tunnel.manual_key_interface, owner_family="ipsec-tunnel"))
        for name in tunnel.ike_gateways or ():
            result.append(resolve_reference(index, tunnel, "ike_gateways", name, ("ike-gateway",), owner_family="ipsec-tunnel"))
        if tunnel.ipsec_crypto_profile:
            result.append(
                resolve_reference(index, tunnel, "ipsec_crypto_profile", tunnel.ipsec_crypto_profile, ("ipsec-crypto-profile",), owner_family="ipsec-tunnel")
            )

    for gateway in config.vpn.ike_gateways:
        if gateway.local_interface:
            result.append(resolve_interface_reference(index, gateway, "local_interface", gateway.local_interface, owner_family="ike-gateway"))
        for field in ("ikev1_crypto_profile", "ikev2_crypto_profile"):
            name = getattr(gateway, field)
            if name:
                result.append(resolve_reference(index, gateway, field, name, ("ike-crypto-profile",), owner_family="ike-gateway"))

    for binding in config.vpn.globalprotect_tunnel_bindings:
        if binding.tunnel_interface:
            result.append(
                resolve_interface_reference(
                    index, binding, "tunnel_interface", binding.tunnel_interface, owner_family="globalprotect-gateway-tunnel-binding"
                )
            )

    for owner_family, objects in (
        ("globalprotect-portal", config.vpn.globalprotect_portals),
        ("globalprotect-gateway", config.vpn.globalprotect_gateways),
    ):
        for owner in objects:
            for field in ("authentication_profile", "certificate_profile", "ssl_tls_service_profile"):
                name = getattr(owner, field, None)
                if name:
                    family = field.replace("_", "-")
                    result.append(
                        resolve_reference(
                            index, owner, field, name, (family,), owner_family=owner_family, source_only=family not in present_families
                        )
                    )
            for client_auth in owner.client_authentication or ():
                if client_auth.authentication_profile:
                    families = ("authentication-profile", "authentication-sequence")
                    result.append(
                        resolve_reference(
                            index,
                            owner,
                            "client_authentication.authentication_profile",
                            client_auth.authentication_profile,
                            families,
                            owner_family=owner_family,
                            source_only=not any(family in present_families for family in families),
                        )
                    )
            if owner_family == "globalprotect-gateway" and owner.local_interface:
                result.append(resolve_interface_reference(index, owner, "local_interface", owner.local_interface, owner_family=owner_family))


__all__ = ["collect_vpn_references"]
