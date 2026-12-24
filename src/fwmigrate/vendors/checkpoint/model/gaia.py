from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from .common import CheckPointObjectReference, CheckPointSourceObject


class CPGaiaInterface(CheckPointSourceObject):
    routing_instance: str | None = None
    ipv4_address: str | None = None
    ipv6_address: str | None = None
    mask_length: int | None = None
    ipv6_mask_length: int | None = None
    state: str | None = None
    link_speed: str | None = None
    speed: str | None = None
    duplex: str | None = None
    duplicity: str | None = None
    auto_negotiation: bool | None = None
    mtu: int | None = None
    label: str | None = None
    depend_on: str | None = None
    monitor_mode: bool | None = None
    original_macaddr: str | None = None
    bond_group: str | None = None
    bond_member_of: str | None = None
    bond_ports: dict[str, bool | None] | None = None
    bond_lacp_rate: str | None = None
    bond_xmit_hash_policy: str | None = None
    bond_mii_interval: int | None = None
    bond_up_delay: int | None = None
    bond_down_delay: int | None = None
    bond_primary: str | None = None
    zone: CheckPointObjectReference | str | None = None
    topology: str | None = None
    vlan_id: int | None = None
    parent_interface: str | None = None
    bond_members: list[str] | None = None
    bond_mode: str | None = None


class CPGaiaRouteNextHop(CheckPointSourceObject):
    next_hop_type: str | None = None
    gateway: str | None = None
    interface: str | None = None
    enabled: bool | None = None
    priority: str | int | None = None
    ping: bool | None = None
    ping6: bool | None = None
    rank: str | int | None = None
    scopelocal: bool | None = None
    monitored_ip: str | None = None
    monitored_ip_option: str | None = None
    blackhole: bool | None = None
    reject: bool | None = None


class CPGaiaStaticRoute(CheckPointSourceObject):
    routing_instance: str | None = None
    address_family: str | None = None
    ipv4_destination: str | None = None
    ipv6_destination: str | None = None
    next_hops: list[CPGaiaRouteNextHop] | None = None
    enabled: bool | None = None
    comment: str | None = None
    rank: str | int | None = None
    scopelocal: bool | None = None
    ping: bool | None = None
    ping6: bool | None = None
    default: bool | None = None


class _CPGaiaNestedSource(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)


class CPGaiaDHCPPool(_CPGaiaNestedSource):
    start: str | None = None
    end: str | None = None
    enabled: bool | None = None
    state: str | None = None


class CPGaiaDHCPSubnet(_CPGaiaNestedSource):
    subnet: str | None = None
    netmask: str | None = None
    prefix: int | None = None
    enabled: bool | None = None
    included_pools: list[CPGaiaDHCPPool] | None = None
    excluded_pools: list[CPGaiaDHCPPool] | None = None
    lease: str | int | None = None
    default_lease: str | int | None = None
    maximum_lease: str | int | None = Field(default=None, alias="max-lease")
    gateway: str | None = None
    domain: str | None = None
    dns_servers: list[str] | None = None


class CPGaiaDHCPServer(CheckPointSourceObject):
    process_state: str | None = None
    enabled: bool | None = None
    subnets: list[CPGaiaDHCPSubnet] | None = None


class CPGaiaUser(CheckPointSourceObject):
    uid: int | str | None = None
    gid: int | str | None = None
    home: str | None = None
    real_name: str | None = None
    lock_out: bool | None = None
    force_password_change: bool | None = None
    authentication_method: str | None = None
    shell: str | None = None
    roles: list[CheckPointObjectReference | str] | None = None
    access_mechanisms: list[str] | None = None


class CPGaiaRBARole(CheckPointSourceObject):
    domain_type: str | None = None
    all_features: bool | None = None
    read_only_features: list[str] | None = None
    read_write_features: list[str] | None = None
    virtual_system_access: list[str] | None = None
    permissions: list[str] | None = None


class CPGaiaRBAUserAssignment(CheckPointSourceObject):
    user: CheckPointObjectReference | str | None = None
    roles: list[CheckPointObjectReference | str] | None = None
    access_mechanisms: list[str] | None = None


class CPVTI(CheckPointSourceObject):
    tunnel_id: int | str | None = None
    tunnel_type: str | None = None
    local_address: str | None = None
    remote_address: str | None = None
    local_device: str | None = None
    interface: str | None = None
    peer: CheckPointObjectReference | str | None = None
    address: str | None = None
    state: str | None = None

__all__ = [
    "CPGaiaDHCPPool", "CPGaiaDHCPServer", "CPGaiaDHCPSubnet", "CPGaiaInterface", "CPGaiaRouteNextHop",
    "CPGaiaRBAUserAssignment", "CPGaiaRBARole", "CPGaiaStaticRoute", "CPGaiaUser",
    "CPVTI",
]
