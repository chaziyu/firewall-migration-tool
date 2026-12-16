"""Version-aware Gaia Clish command registry for Check Point live collection."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, Optional, Tuple


@dataclass(frozen=True)
class GaiaCommandSpec:
    source_command: str
    cli_command: str
    data_key: str = "command_output"
    evidence_class: str = "operational"  # "config" or "operational"
    category: str = "system"
    minimum_gaia_version: Optional[str] = None
    required: bool = False


GAIA_COMMAND_REGISTRY: Dict[str, GaiaCommandSpec] = {
    "gaia/show-configuration": GaiaCommandSpec(
        "gaia/show-configuration", "show configuration",
        data_key="cli_text", evidence_class="config", category="system", required=True,
    ),
    "gaia/show-version-product": GaiaCommandSpec(
        "gaia/show-version-product", "show version product",
        evidence_class="operational", category="system",
    ),
    "gaia/show-asset-system": GaiaCommandSpec(
        "gaia/show-asset-system", "show asset system",
        evidence_class="operational", category="system",
    ),
    "gaia/show-interfaces-all": GaiaCommandSpec(
        "gaia/show-interfaces-all", "show interfaces all",
        evidence_class="config", category="interfaces",
    ),
    "gaia/show-bonding-groups": GaiaCommandSpec(
        "gaia/show-bonding-groups", "show bonding groups",
        evidence_class="config", category="interfaces",
    ),
    "gaia/show-route-static-all": GaiaCommandSpec(
        "gaia/show-route-static-all", "show route static all",
        evidence_class="config", category="routing",
    ),
    "gaia/show-ipv6-route-static-all": GaiaCommandSpec(
        "gaia/show-ipv6-route-static-all", "show ipv6 route static all",
        evidence_class="config", category="routing",
    ),
    "gaia/show-bgp-summary": GaiaCommandSpec(
        "gaia/show-bgp-summary", "show bgp summary",
        evidence_class="operational", category="routing",
    ),
    "gaia/show-ospf-summary": GaiaCommandSpec(
        "gaia/show-ospf-summary", "show ospf summary",
        evidence_class="operational", category="routing",
    ),
    "gaia/show-dhcp-server-all": GaiaCommandSpec(
        "gaia/show-dhcp-server-all", "show dhcp server all",
        evidence_class="config", category="dhcp",
    ),
    "gaia/show-dhcp-server-status": GaiaCommandSpec(
        "gaia/show-dhcp-server-status", "show dhcp server status",
        evidence_class="operational", category="dhcp",
    ),
    "gaia/show-dhcp-server-subnets": GaiaCommandSpec(
        "gaia/show-dhcp-server-subnets", "show dhcp server subnets",
        evidence_class="config", category="dhcp",
    ),
    "gaia/show-dns": GaiaCommandSpec(
        "gaia/show-dns", "show dns",
        evidence_class="config", category="dns",
    ),
    "gaia/show-ntp-active": GaiaCommandSpec(
        "gaia/show-ntp-active", "show ntp active",
        evidence_class="operational", category="ntp",
    ),
    "gaia/show-users": GaiaCommandSpec(
        "gaia/show-users", "show users",
        evidence_class="config", category="aaa",
    ),
    "gaia/show-rba-all": GaiaCommandSpec(
        "gaia/show-rba-all", "show rba all",
        evidence_class="config", category="aaa",
    ),
    "gaia/show-rba-roles": GaiaCommandSpec(
        "gaia/show-rba-roles", "show rba roles",
        evidence_class="config", category="aaa",
    ),
    "gaia/show-rba-users": GaiaCommandSpec(
        "gaia/show-rba-users", "show rba users",
        evidence_class="config", category="aaa",
    ),
    "gaia/show-vpn-tunnels": GaiaCommandSpec(
        "gaia/show-vpn-tunnels", "show vpn tunnels",
        evidence_class="operational", category="vpn",
    ),
}


def parse_gaia_version(text: Optional[str]) -> Tuple[int, ...]:
    """Extract Gaia release version tuple (e.g. 'R81.20' -> (81, 20))."""
    if not text:
        return ()
    match = re.search(r"R?(\d+(?:\.\d+)*)", str(text), re.IGNORECASE)
    if not match:
        return ()
    return tuple(int(part) for part in match.group(1).split("."))


def is_gaia_command_supported(spec: GaiaCommandSpec, gaia_version: Optional[str]) -> bool:
    """Return whether a Gaia Clish command is supported on the detected Gaia release."""
    if not spec.minimum_gaia_version or not gaia_version:
        return True
    actual = parse_gaia_version(gaia_version)
    required = parse_gaia_version(spec.minimum_gaia_version)
    if not actual or not required:
        return True
    width = max(len(actual), len(required))
    return actual + (0,) * (width - len(actual)) >= required + (0,) * (width - len(required))
