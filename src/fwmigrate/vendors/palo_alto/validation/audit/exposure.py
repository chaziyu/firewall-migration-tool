"""Security audit exposure rules (management profile exposure)."""

from __future__ import annotations

from ..collector import PANValidationCollector
from ..context import PANValidationContext

_RISKY_MGMT_PROTOCOLS = frozenset({"http", "telnet", "snmp"})


def audit_exposure(context: PANValidationContext, collector: PANValidationCollector) -> None:
    """Flag management profiles enabling cleartext or high-risk protocols."""
    for profile in context.config.network.management_profiles:
        enabled = sorted(
            proto
            for proto, value in (profile.protocols or {}).items()
            if proto.lower() in _RISKY_MGMT_PROTOCOLS and str(value).strip().lower() in {"yes", "true", "1"}
        )
        if enabled:
            collector.add(
                "warning",
                "exposure",
                f"management profile {profile.name!r} enables high-risk protocols: {', '.join(enabled)}",
                profile,
                "protocols",
                code="PAN_RISKY_MGMT_PROTOCOL",
                category="security",
                evidence=", ".join(enabled),
            )


__all__ = ["audit_exposure"]
