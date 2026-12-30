"""Revision-scoped VMS objects, kept separate from deployment objects."""

from pydantic import BaseModel, Field

from ..objects.address import CiscoFTDNetworkAddress, CiscoFTDNetworkGroup
from ..base import CiscoFTDReference
from ..network.interface import CiscoFTDSecurityZone
from ..objects.service import CiscoFTDPortObjectGroup, CiscoFTDProtocolPortObject
from .native import CiscoFTDNativeResource

class CiscoFTDSnapshotResource(CiscoFTDNativeResource):
    members: list[CiscoFTDReference] = Field(default_factory=list)

class CiscoFTDSnapshotInventory(BaseModel):
    network_addresses: list[CiscoFTDNetworkAddress] = Field(default_factory=list)
    network_groups: list[CiscoFTDNetworkGroup] = Field(default_factory=list)
    protocol_port_objects: list[CiscoFTDProtocolPortObject] = Field(default_factory=list)
    port_object_groups: list[CiscoFTDPortObjectGroup] = Field(default_factory=list)
    security_zones: list[CiscoFTDSecurityZone] = Field(default_factory=list)
    other_objects: list[CiscoFTDSnapshotResource] = Field(default_factory=list)
