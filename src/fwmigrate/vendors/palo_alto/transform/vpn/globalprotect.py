"""PAN-OS GlobalProtect portal and gateway semantic derivation."""

from __future__ import annotations

from .models import PANGlobalProtectSemantics


def derive_globalprotect(portals, gateways) -> tuple[PANGlobalProtectSemantics, ...]:
    result: list[PANGlobalProtectSemantics] = []
    for portal in portals:
        result.append(
            PANGlobalProtectSemantics(
                name=portal.name,
                kind="globalprotect-portal",
                source_scope=portal.scope,
                source_path=portal.source_path,
                authentication_profile=getattr(portal, "authentication_profile", None),
                ssl_tls_service_profile=getattr(portal, "ssl_tls_service_profile", None),
            )
        )
    for gateway in gateways:
        result.append(
            PANGlobalProtectSemantics(
                name=gateway.name,
                kind="globalprotect-gateway",
                source_scope=gateway.scope,
                source_path=gateway.source_path,
                local_interface=getattr(gateway, "local_interface", None),
                authentication_profile=getattr(gateway, "authentication_profile", None),
                ssl_tls_service_profile=getattr(gateway, "ssl_tls_service_profile", None),
            )
        )
    return tuple(result)


__all__ = ["derive_globalprotect"]
