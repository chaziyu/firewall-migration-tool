"""Lightweight supported-vendor constants for simulator application routes."""

SUPPORTED_POLICY_VENDORS = frozenset({"fortigate", "palo_alto", "cisco_asa"})
SUPPORTED_DIFF_VENDORS = frozenset({"fortigate", "palo_alto", "cisco_asa", "juniper_srx"})
SUPPORTED_ROUTE_VENDORS = SUPPORTED_DIFF_VENDORS | {"checkpoint"}


__all__ = ["SUPPORTED_POLICY_VENDORS", "SUPPORTED_ROUTE_VENDORS", "SUPPORTED_DIFF_VENDORS"]
