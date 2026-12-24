"""Lightweight supported-vendor constants for simulator application routes."""

SUPPORTED_POLICY_VENDORS = frozenset({"fortigate", "palo_alto", "cisco_asa"})
SUPPORTED_ROUTE_VENDORS = frozenset({"fortigate", "palo_alto", "cisco_asa", "juniper_srx"})


__all__ = ["SUPPORTED_POLICY_VENDORS", "SUPPORTED_ROUTE_VENDORS"]
