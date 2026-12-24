"""Pair-owned support guidance for Cisco ASA to Cisco FTD."""

SUPPORT_LIMITS = (
    "Explicit FMC REST API 7.7.0 requests for IPv4 hosts, networks, ranges, network groups, TCP/UDP port objects, port groups, security zones, Access Control Policies/Rules, and FTD NAT Policies/Rules (Auto + Manual) are supported.",
    "Target security zone to FTD device interface assignment must be confirmed manually in FMC.",
    "Egress/global ACLs, MPF/L7 inspection, AnyConnect/WebVPN, site-to-site IPsec VPN, static routes, and ambiguous NAT rules remain blocked or manual.",
    "Output request specifications and shell scripts do not authenticate, push to device, or deploy policies.",
)
