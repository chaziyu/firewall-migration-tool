"""PAN-OS Excel row builders (vpn)."""

from __future__ import annotations

from typing import Any, Iterator


from .shared import (
    _PANExcelContext,
    _base,
    _text,
)


def _portal_gateway_rows(context: _PANExcelContext) -> Iterator[dict[str, Any]]:
    for portal in context.config.vpn.globalprotect_portals:
        for client_config in portal.client_configs or ():
            for gateway in client_config.gateways or ():
                row = _base(context, portal, "globalprotect-portal-gateway")
                row.update({"Portal": portal.name, "Client Config": client_config.name, "Gateway Type": gateway.gateway_type,
                            "Gateway": gateway.gateway, "Priority": gateway.priority, "Additional Settings": _text(gateway.raw_extra)})
                yield row
    return

def _clientless_vpn_rows(context: _PANExcelContext) -> Iterator[dict[str, Any]]:
    for portal in context.config.vpn.globalprotect_portals:
        vpn = portal.clientless_vpn
        if vpn is None:
            continue
        row = _base(context, portal, "globalprotect-clientless-vpn")
        row.update({"Portal": portal.name, "Hostname": vpn.hostname, "Security Zone": vpn.security_zone, "Login Lifetime": vpn.login_lifetime,
                    "Inactivity Logout": vpn.inactivity_logout, "Maximum Users": vpn.maximum_users, "DNS Proxy": vpn.dns_proxy,
                    "Additional Settings": _text(vpn.raw_extra)})
        yield row
    return
