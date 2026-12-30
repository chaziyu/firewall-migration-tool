"""Version-aware PAN-OS predefined service definitions."""

from __future__ import annotations

from ..effective_values.resolver import predefined_service_ports


def resolve_predefined_services(config) -> dict[str, tuple[str, ...]]:
    """Return documented predefined service port definitions for the source version."""
    return predefined_service_ports(config)


__all__ = ["resolve_predefined_services"]
