"""Shared scoped indexes for one FortiGate topology build."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
import json

from ...model.config import FortiGateConfig
from ...model.network.interface import FGInterface
from ...model.network.sdwan import FGSDWANSettings
from .sdwan import SDWANSettingsIndex, build_sdwan_settings_index


@dataclass(slots=True)
class TopologyBuildContext:
    """One-pass scoped interface and per-parent SD-WAN lookup indexes."""

    interfaces_by_scope_name: dict[tuple[str | None, str], tuple[FGInterface, ...]]
    interface_indexes_by_scope_name: dict[tuple[str | None, str], tuple[int, ...]]
    interface_identity_by_object: dict[int, str]
    sdwan_indexes_by_object: dict[int, SDWANSettingsIndex]
    interface_topology_by_scope_name: dict[tuple[str | None, str], tuple[object, ...]] = field(default_factory=dict)
    vpn_topology_by_scope_name: dict[tuple[str | None, str], tuple[object, ...]] = field(default_factory=dict)

    @classmethod
    def build(cls, config: FortiGateConfig) -> TopologyBuildContext:
        interfaces: dict[tuple[str | None, str], list[FGInterface]] = defaultdict(list)
        indexes: dict[tuple[str | None, str], list[int]] = defaultdict(list)
        identities: dict[int, str] = {}
        for position, interface in enumerate(config.network.interfaces):
            key = (interface.vdom, interface.name)
            interfaces[key].append(interface)
            indexes[key].append(position)
            encoded = json.dumps(key, ensure_ascii=True, separators=(",", ":"))
            identities[id(interface)] = f"interface:{encoded}"

        sdwan_indexes: dict[int, SDWANSettingsIndex] = {}
        for settings in (*config.network.sdwan_settings, *config.network.virtual_wan_links):
            if id(settings) not in sdwan_indexes:
                sdwan_indexes[id(settings)] = build_sdwan_settings_index(settings)

        return cls(
            interfaces_by_scope_name={key: tuple(value) for key, value in interfaces.items()},
            interface_indexes_by_scope_name={key: tuple(value) for key, value in indexes.items()},
            interface_identity_by_object=identities,
            sdwan_indexes_by_object=sdwan_indexes,
        )

    def sdwan_index(self, settings: FGSDWANSettings) -> SDWANSettingsIndex:
        index = self.sdwan_indexes_by_object.get(id(settings))
        if index is None:
            index = build_sdwan_settings_index(settings)
            self.sdwan_indexes_by_object[id(settings)] = index
        return index

    def interface_identity(self, interface: FGInterface) -> str:
        identity = self.interface_identity_by_object.get(id(interface))
        if identity is not None:
            return identity
        encoded = json.dumps((interface.vdom, interface.name), ensure_ascii=True, separators=(",", ":"))
        return f"interface:{encoded}"

    def bind_interface_topology(self, topology) -> None:
        interfaces: dict[tuple[str | None, str], list[object]] = defaultdict(list)
        vpns: dict[tuple[str | None, str], list[object]] = defaultdict(list)
        for item in topology.interfaces:
            interfaces[(item.vdom, item.name)].append(item)
        for item in topology.vpns:
            vpns[(item.vdom, item.name)].append(item)
        self.interface_topology_by_scope_name = {
            key: tuple(value) for key, value in interfaces.items()
        }
        self.vpn_topology_by_scope_name = {
            key: tuple(value) for key, value in vpns.items()
        }


def build_topology_context(config: FortiGateConfig) -> TopologyBuildContext:
    """Build indexes shared by interface, VPN, SD-WAN and switch topology."""
    return TopologyBuildContext.build(config)


__all__ = ["TopologyBuildContext", "build_topology_context"]
