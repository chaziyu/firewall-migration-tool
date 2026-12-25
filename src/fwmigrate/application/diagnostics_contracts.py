"""Lightweight constants shared by diagnostic application and HTTP layers."""

SUPPORTED_DIAGNOSTIC_VENDORS = frozenset({"fortigate", "palo_alto", "cisco_asa", "juniper_srx"})


SUPPORTED_STATIC_AUDIT_VENDORS = SUPPORTED_DIAGNOSTIC_VENDORS | {"cisco_ftd"}

__all__ = ["SUPPORTED_DIAGNOSTIC_VENDORS", "SUPPORTED_STATIC_AUDIT_VENDORS"]
