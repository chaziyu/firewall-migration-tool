"""Verified version-specific PAN-OS default specifications by domain."""

from __future__ import annotations

from .firewall import FIREWALL_SECURITY_RULE_DEFAULTS
from .network import NETWORK_DEFAULTS
from .vpn import VPN_DEFAULTS

__all__ = [
    "FIREWALL_SECURITY_RULE_DEFAULTS",
    "NETWORK_DEFAULTS",
    "VPN_DEFAULTS",
]
