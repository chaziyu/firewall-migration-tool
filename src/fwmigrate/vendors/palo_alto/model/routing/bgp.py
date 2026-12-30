from __future__ import annotations

from typing import Any

from ..common.base import PANNestedSourceModel


class PANBGPPeer(PANNestedSourceModel):
    name: str | None = None
    enable: str | None = None
    peer_as: str | None = None
    peer_address: str | None = None
    local_interface: str | None = None
    local_ip: str | None = None
    bfd_profile: str | None = None
    hold_time: str | None = None


class PANBGPPeerGroup(PANNestedSourceModel):
    name: str | None = None
    enable: str | None = None
    auth_profile: str | None = None
    peers: list[PANBGPPeer] | None = None


class PANBGPPrefixMatch(PANNestedSourceModel):
    prefix: str | None = None
    exact: str | None = None


class PANBGPPolicyRule(PANNestedSourceModel):
    name: str | None = None
    enable: str | None = None
    peers: list[str] | None = None
    prefix_matches: list[PANBGPPrefixMatch] | None = None
    route_table: list[str] | None = None
    action: str | None = None


class PANBGPConfig(PANNestedSourceModel):
    enable: str | None = None
    router_id: str | None = None
    local_as: str | None = None
    bfd_profile: str | None = None
    redistribution_rules: list[str] | None = None
    peer_groups: list[PANBGPPeerGroup] | None = None
    import_rules: list[PANBGPPolicyRule] | None = None
    export_rules: list[PANBGPPolicyRule] | None = None
    dampening_profiles: dict[str, Any] | None = None
    routing_options: dict[str, Any] | None = None
