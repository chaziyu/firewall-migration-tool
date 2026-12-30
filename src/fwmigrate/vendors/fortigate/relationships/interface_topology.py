"""Compatibility exports for the interface-topology module moved in R2."""

from .topology.interfaces import (
    InterfaceTopology,
    InterfaceTopologyEntry,
    VPNTopologyEntry,
    build_interface_topology,
)

__all__ = [
    "InterfaceTopology",
    "InterfaceTopologyEntry",
    "VPNTopologyEntry",
    "build_interface_topology",
]
