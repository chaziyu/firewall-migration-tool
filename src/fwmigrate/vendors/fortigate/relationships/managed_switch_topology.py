"""Compatibility exports for the managed-switch topology module moved in R2."""

from .topology.managed_switches import (
    ManagedSwitchPortTopology,
    ManagedSwitchTopology,
    ManagedSwitchTopologyEdge,
    ManagedSwitchTopologyFinding,
    build_managed_switch_topology,
    port_identity,
    switch_identity,
)

__all__ = [
    "ManagedSwitchPortTopology",
    "ManagedSwitchTopology",
    "ManagedSwitchTopologyEdge",
    "ManagedSwitchTopologyFinding",
    "build_managed_switch_topology",
    "port_identity",
    "switch_identity",
]
