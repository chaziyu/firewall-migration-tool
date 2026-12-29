from __future__ import annotations

from pydantic import Field

from .common import CheckPointObjectReference, CheckPointSourceObject


class CPGatewayInterface(CheckPointSourceObject):
    ipv4_address: str | None = Field(default=None, alias="ipv4-address")
    ipv4_network_mask: str | None = Field(default=None, alias="ipv4-network-mask")
    ipv4_mask_length: int | None = Field(default=None, alias="ipv4-mask-length")
    ipv6_address: str | None = Field(default=None, alias="ipv6-address")
    ipv6_mask_length: int | None = Field(default=None, alias="ipv6-mask-length")
    interface_type: str | None = Field(default=None, alias="interface-type")
    zone: CheckPointObjectReference | str | None = Field(default=None, alias="security-zone")
    topology: str | None = None
    topology_settings: dict | None = Field(default=None, alias="topology-settings")
    anti_spoofing: bool | None = Field(default=None, alias="anti-spoofing")
    anti_spoofing_settings: dict | None = Field(default=None, alias="anti-spoofing-settings")
    backup_mtu: int | None = Field(default=None, alias="backup-mtu")
    backup_interface_settings: dict | None = Field(default=None, alias="backup-interface-settings")
    backup_native_interface_evidence: dict | None = Field(default=None, alias="backup-native-interface-evidence")
    backup_normalized_interface_evidence: dict | None = Field(default=None, alias="backup-normalized-interface-evidence")


class CPGateway(CheckPointSourceObject):
    gateway_type: str | None = None
    management_identity: str | None = None
    address: str | None = None
    software_version: str | None = Field(default=None, alias="software-version")
    operating_system: str | None = Field(default=None, alias="operating-system")
    version_source: str | None = Field(default=None, alias="version-source")
    interfaces: list[CPGatewayInterface] | None = None
    topology: dict | None = None
    zone: CheckPointObjectReference | str | None = None
    vpn: dict | None = None
    nat_settings: dict | None = None


class CPCluster(CPGateway):
    members: list[CheckPointObjectReference | str] | None = None
    cluster_mode: str | None = None


class CPInteroperableDevice(CPGateway):
    pass


__all__ = ["CPCluster", "CPGateway", "CPGatewayInterface", "CPInteroperableDevice"]
