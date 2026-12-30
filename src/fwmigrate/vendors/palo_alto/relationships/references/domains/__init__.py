"""PAN-OS domain-specific reference collectors."""

from __future__ import annotations

from . import firewall, identity, nat, network, objects, routing, security, vpn

__all__ = [
    "firewall",
    "identity",
    "nat",
    "network",
    "objects",
    "routing",
    "security",
    "vpn",
]
