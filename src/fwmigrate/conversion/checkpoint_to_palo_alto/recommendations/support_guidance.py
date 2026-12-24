"""Pair-owned support guidance for Check Point R81 to Palo Alto PAN-OS 11.1."""

SUPPORT_LIMITS = (
    "IPv4 hosts, networks, ranges, unambiguous FQDNs, static address groups, TCP/UDP services/groups, Gaia L3 interfaces/zones/static routes, L3/L4 Access Control rules, and deterministic NAT rules are supported.",
    "Inline layers, Identity Awareness/Access Roles, Application Control/URLF, Threat Prevention, VPN communities, and IPv6/wildcard/dynamic objects remain manual.",
    "Load generated .set commands onto standalone PAN-OS 11.1, run commit check, and commit manually.",
)
