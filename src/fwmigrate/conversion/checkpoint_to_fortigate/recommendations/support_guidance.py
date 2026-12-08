"""Pair-owned support guidance for Check Point R81 to FortiOS 7.4.6."""

SUPPORT_LIMITS = (
    "IPv4 hosts, networks, ranges, unambiguous FQDNs, static address groups, TCP/UDP services/groups, Gaia L3 interfaces/zones/static routes, L3/L4 policies, and deterministic Central-NAT SNAT/VIP rules are supported.",
    "Target FortiGate VDOM must have Central NAT mode enabled (CLI export never changes device NAT mode).",
    "Inline layers, Identity Awareness/Access Roles, Application Control/URLF, Threat Prevention, VPN communities, and IPv6/wildcard/dynamic objects remain manual.",
)
