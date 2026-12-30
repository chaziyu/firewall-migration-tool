"""Immutable, analysis-owned effective-value indexes."""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Mapping

from ...model.common.scope import source_scope
from ...model.common.source_identity import FGSourceIdentity
from ...relationships.references.models import ResolutionStatus


@dataclass(frozen=True, slots=True)
class EffectiveValueIndex:
    by_legacy_key: Mapping[tuple[str, str, str, str], Any]
    ambiguous_legacy_keys: frozenset[tuple[str, str, str, str]]
    by_identity: Mapping[tuple[FGSourceIdentity, str], Any]
    ambiguous_identity_keys: frozenset[tuple[FGSourceIdentity, str]]

    @classmethod
    def build(cls, values, *, config=None, relationships=None) -> EffectiveValueIndex:
        legacy: dict[tuple[str, str, str, str], Any] = {}
        ambiguous_legacy: set[tuple[str, str, str, str]] = set()
        identities: dict[tuple[FGSourceIdentity, str], Any] = {}
        ambiguous_identity: set[tuple[FGSourceIdentity, str]] = set()

        for value in values:
            key = (value.vdom, value.kind, str(value.name), value.field)
            if key in legacy:
                ambiguous_legacy.add(key)
            else:
                legacy[key] = value.value
            identity = _identity_for(value, config, relationships)
            if identity is None:
                continue
            identity_key = (identity, value.field)
            if identity_key in identities:
                ambiguous_identity.add(identity_key)
            else:
                identities[identity_key] = value.value

        return cls(
            by_legacy_key=MappingProxyType(legacy),
            ambiguous_legacy_keys=frozenset(ambiguous_legacy),
            by_identity=MappingProxyType(identities),
            ambiguous_identity_keys=frozenset(ambiguous_identity),
        )

    def lookup(self, vdom: str | None, kind: str, name: str, field: str):
        if vdom is None:
            return None
        key = (vdom, kind, str(name), field)
        if key in self.ambiguous_legacy_keys:
            return None
        return self.by_legacy_key.get(key)

    def resolve_identity(self, identity: FGSourceIdentity, field: str):
        key = (identity, field)
        if key in self.ambiguous_identity_keys:
            return ResolutionStatus.AMBIGUOUS, None
        if key not in self.by_identity:
            return ResolutionStatus.MISSING, None
        return ResolutionStatus.RESOLVED, self.by_identity[key]


_SOURCE_PATHS = {
    "policy": "firewall policy",
    "vip": "firewall vip",
    "address": "firewall address",
    "ip_pool": "firewall ippool",
    "interface": "system interface",
    "static_route": "router static",
    "service": "firewall service custom",
    "dhcp_server": "system dhcp server",
    "system_settings": "system settings",
    "ipsec_phase1": "vpn ipsec phase1-interface",
    "ipsec_phase2": "vpn ipsec phase2-interface",
}


def _identity_for(value, config, relationships) -> FGSourceIdentity | None:
    if value.vdom is None:
        return None
    if config is not None:
        for record in _records_for(config, value.kind):
            if _scope(record) != value.vdom or _name(record, value.kind) != str(value.name):
                continue
            if relationships is not None and (identity := relationships.identity_for(record)) is not None:
                return identity
    source_path = _SOURCE_PATHS.get(value.kind)
    if source_path is None:
        return None
    return FGSourceIdentity(
        scope=source_scope("vdom", value.vdom),
        source_path=source_path,
        object_name=str(value.name),
    )


def _scope(record):
    return getattr(record, "vdom", None)


def _name(record, kind: str) -> str:
    if kind == "policy":
        return str(record.policy_id)
    if kind == "static_route":
        return str(record.seq_num)
    if kind == "dhcp_server":
        return str(record.id)
    if kind == "system_settings":
        return str(record.vdom)
    return str(record.name)


def _records_for(config, kind: str):
    if kind == "policy":
        return config.firewall.firewall_policies
    if kind == "vip":
        from ..address_families import ipv4_vips
        return ipv4_vips(config)
    if kind == "address":
        return tuple(item for item in config.objects.addresses if item.address_family == "ipv4")
    if kind == "ip_pool":
        from ..address_families import ipv4_ip_pools
        return ipv4_ip_pools(config)
    if kind == "interface":
        return config.network.interfaces
    if kind == "static_route":
        return config.routing.static_routes
    if kind == "service":
        return config.objects.services
    if kind == "dhcp_server":
        from ..address_families import ipv4_dhcp_servers
        return ipv4_dhcp_servers(config)
    if kind == "system_settings":
        return config.system.system_settings
    if kind == "ipsec_phase1":
        return config.vpn.ipsec_phase1
    if kind == "ipsec_phase2":
        return config.vpn.ipsec_phase2
    return ()


def effective_value(derived, vdom, kind, name, field):
    values = getattr(derived, "effective_values", ())
    if not values or vdom is None:
        return None
    context = getattr(derived, "transformation_context", None)
    index = getattr(context, "effective_value_index", None) if context is not None else None
    if index is None:
        index = EffectiveValueIndex.build(values)
    return index.lookup(vdom, kind, str(name), field)


__all__ = ["EffectiveValueIndex", "effective_value"]
