"""Version-scoped FortiOS default facts used by source transformations.

Facts here are data only. Applicability and evidence selection belong to the
transformation resolver; these URLs point to exact-release CLI references.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


CLI_REFERENCES = {
    "7.2.13": "https://fortinetweb.s3.amazonaws.com/docs.fortinet.com/v2/attachments/9b85aed5-fafc-11f0-8b43-d2943efe5b2f/FortiOS-7.2.13-CLI_Reference.pdf",
    "7.4.6": "https://fortinetweb.s3.amazonaws.com/docs.fortinet.com/v2/attachments/cb8d6b09-b8b3-11ef-9411-ae1fcf29f169/FortiOS-7.4.6-CLI_Reference.pdf",
}


@dataclass(frozen=True, slots=True)
class FortiOSDefault:
    native_path: str
    kind: str
    field: str
    version: str
    value: Any
    predicate: str
    reference: str
    complete_source_required: bool = False


# Per-release page locations checked against the matching official CLI PDFs.
_SECTION_PAGES = {
    "7.2.13": {
        "policy": 425,
        "address": 350,
        "ip_pool": 403,
        "vip": 564,
        "route": 1011,
        "service": 501,
        "dhcp": 1232,
        "settings": 1661,
        "interface": 1379,
        "phase1": 1896,
        "phase2": 1934,
    },
    "7.4.6": {
        "policy": 369,
        "address": 289,
        "ip_pool": 344,
        "vip": 507,
        "route": 970,
        "service": 444,
        "dhcp": 1208,
        "settings": 1671,
        "interface": 1344,
        "phase1": 1889,
        "phase2": 1944,
    },
}


_GENERAL = (
    ("firewall policy", "policy", "action", "deny", "owning VDOM is known; field is absent", "policy"),
    ("firewall policy", "policy", "nat", "disable", "owning VDOM is known; field is absent", "policy"),
    ("firewall policy", "policy", "status", "enable", "owning VDOM is known; field is absent", "policy"),
    ("firewall policy", "policy", "srcaddr_negate", "disable", "owning VDOM is known; field is absent", "policy"),
    ("firewall policy", "policy", "dstaddr_negate", "disable", "owning VDOM is known; field is absent", "policy"),
    ("firewall policy", "policy", "service_negate", "disable", "owning VDOM is known; field is absent", "policy"),
    ("firewall policy", "policy", "utm_status", "disable", "owning VDOM is known; field is absent", "policy"),
    ("firewall policy", "policy", "logtraffic", "utm", "owning VDOM is known; field is absent", "policy"),
    ("firewall address", "address", "type", "ipmask", "IPv4 address record; owning VDOM known; field absent", "address"),
    ("firewall address", "address", "subnet", "0.0.0.0 0.0.0.0", "IPv4 address record; type absent or ipmask; field absent", "address"),
    ("firewall ippool", "ip_pool", "type", "overload", "IPv4 pool; owning VDOM known; field absent", "ip_pool"),
    ("firewall vip", "vip", "type", "static-nat", "IPv4 VIP; owning VDOM known; field absent", "vip"),
    ("firewall vip", "vip", "protocol", "tcp", "IPv4 VIP; owning VDOM known; field absent", "vip"),
    ("system interface", "interface", "mode", "static", "owning VDOM known; field absent", "interface"),
    ("system interface", "interface", "status", "up", "owning VDOM known; field absent", "interface"),
    ("router static", "static_route", "status", "enable", "owning VDOM known; field absent", "route"),
    ("router static", "static_route", "distance", 10, "owning VDOM known; field absent", "route"),
    ("router static", "static_route", "dst", "0.0.0.0 0.0.0.0", "owning VDOM known; field absent", "route"),
    ("router static", "static_route", "priority", 1, "owning VDOM known; field absent", "route"),
    ("firewall service custom", "service", "protocol_number", 0, "service protocol is IP; field absent", "service"),
    ("system dhcp server", "dhcp_server", "status", "enable", "owning VDOM known; field absent", "dhcp"),
    ("system dhcp server", "dhcp_server", "server_type", "regular", "owning VDOM known; field absent", "dhcp"),
    ("system dhcp server", "dhcp_server", "ip_mode", "range", "owning VDOM known; field absent", "dhcp"),
    ("system dhcp server", "dhcp_server", "dns_service", "specify", "owning VDOM known; field absent", "dhcp"),
    ("system dhcp server", "dhcp_server", "lease_time", 604800, "owning VDOM known; field absent", "dhcp"),
    ("system settings", "system_settings", "ngfw_mode", "profile-based", "exactly one settings record in owning VDOM; field absent", "settings"),
    ("system settings", "system_settings", "central_nat", "disable", "exactly one settings record in owning VDOM; field absent", "settings"),
)


GENERAL_DEFAULTS = tuple(
    FortiOSDefault(
        native_path=f"config {native_path}",
        kind=_kind,
        field=field,
        version=version,
        value=value,
        predicate=predicate,
        reference=f"{CLI_REFERENCES[version]}#page={_SECTION_PAGES[version][section]}",
    )
    for version in CLI_REFERENCES
    for native_path, _kind, field, value, predicate, section in _GENERAL
)

GENERAL_DEFAULT_INDEX = {
    (fact.version, fact.kind, fact.field): fact for fact in GENERAL_DEFAULTS
}


VPN_DEFAULTS = {
    "7.2.13": {
        "ipsec_phase1": {
            "type": "static", "ip_version": "4", "ike_version": "1", "mode": "main",
            "authmethod": "psk", "keylife": 86400, "dhgrp": (14,), "mode_cfg": "disable",
            "eap": "disable", "xauthtype": "disable", "transport": "udp",
            "nattraversal": "enable", "dpd": "on-demand", "passive_mode": "disable",
            "fragmentation": "enable", "network_overlay": "disable", "ppk": "disable",
            "rekey": "enable", "add_route": "disable",
        },
        "ipsec_phase2": {
            "pfs": "enable", "dhgrp": (14,), "keylife_type": "seconds",
            "keylifeseconds": 43200, "encapsulation": "tunnel-mode",
            "src_addr_type": "subnet", "dst_addr_type": "subnet",
            "src_subnet": "0.0.0.0 0.0.0.0", "dst_subnet": "0.0.0.0 0.0.0.0",
            "protocol": 0, "src_port": 0, "dst_port": 0, "replay": "enable",
            "auto_negotiate": "disable", "keepalive": "disable", "add_route": "phase1",
        },
    },
    "7.4.6": {
        "ipsec_phase1": {
            "type": "static", "ip_version": "4", "ike_version": "1", "mode": "main",
            "authmethod": "psk", "local_gw": "0.0.0.0", "keylife": 86400,
            "dhgrp": (14,), "mode_cfg": "disable", "eap": "disable", "xauthtype": "disable",
            "transport": "udp", "nattraversal": "enable", "dpd": "on-demand",
            "dpd_retrycount": 3, "passive_mode": "disable", "fragmentation": "enable",
            "network_overlay": "disable", "ppk": "disable", "rekey": "enable", "add_route": "disable",
        },
        "ipsec_phase2": {
            "pfs": "enable", "dhgrp": (14,), "keylife_type": "seconds",
            "keylifeseconds": 43200, "encapsulation": "tunnel-mode",
            "src_addr_type": "subnet", "dst_addr_type": "subnet",
            "src_subnet": "0.0.0.0 0.0.0.0", "dst_subnet": "0.0.0.0 0.0.0.0",
            "protocol": 0, "src_port": 0, "dst_port": 0, "replay": "enable",
            "auto_negotiate": "disable", "keepalive": "disable", "add_route": "phase1",
        },
    },
}


def default_reference(version: str, kind: str, field: str) -> str | None:
    if kind not in {"ipsec_phase1", "ipsec_phase2"}:
        match = next((row for row in GENERAL_DEFAULTS if row.version == version and row.kind == kind
                      and row.field == field), None)
        return match.reference if match else None
    section = "phase1" if kind == "ipsec_phase1" else "phase2"
    return f"{CLI_REFERENCES[version]}#page={_SECTION_PAGES[version][section]}"


__all__ = ["FortiOSDefault", "CLI_REFERENCES", "GENERAL_DEFAULTS", "VPN_DEFAULTS", "default_reference"]
