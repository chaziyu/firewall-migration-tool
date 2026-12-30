"""PAN-OS service protocol and port-range normalization."""

from __future__ import annotations

from ..common.normalization import normalize_port_tokens
from .models import PANProtocolPortSemantics


def derive_service_protocols(service) -> tuple[PANProtocolPortSemantics, ...]:
    """Extract normalized protocol/port entries from an explicit PANService."""
    entries: list[PANProtocolPortSemantics] = []
    for proto_name in ("tcp", "udp", "sctp"):
        branch = getattr(service, proto_name, None)
        if branch is None:
            continue
        entries.append(
            PANProtocolPortSemantics(
                protocol=proto_name,
                destination_ports=normalize_port_tokens(getattr(branch, "port", None)),
                source_ports=normalize_port_tokens(getattr(branch, "source_port", None)),
                has_override=getattr(branch, "override", None) is not None,
            )
        )
    return tuple(entries)


__all__ = ["derive_service_protocols"]
