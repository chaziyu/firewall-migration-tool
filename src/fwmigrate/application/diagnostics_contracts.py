"""Lightweight constants shared by diagnostic application and HTTP layers."""

SUPPORTED_DIAGNOSTIC_VENDORS = frozenset({"fortigate", "palo_alto", "cisco_asa", "juniper_srx"})


__all__ = ["SUPPORTED_DIAGNOSTIC_VENDORS"]
