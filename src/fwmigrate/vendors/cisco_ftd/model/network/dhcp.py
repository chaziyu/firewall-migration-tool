"""Cisco FTD DHCP configuration models."""

from __future__ import annotations
from typing import Any, List, Optional
from ..base import CiscoFTDReference, CiscoFTDSourceRecord

class CiscoFTDDHCPServer(CiscoFTDSourceRecord):
    interface: Optional[CiscoFTDReference] = None

class CiscoFTDDHCPRelaySettings(CiscoFTDSourceRecord):
    relay_agents: Optional[List[Any]] = None
    relay_servers: Optional[List[Any]] = None
    ipv4_timeout_seconds: Optional[Any] = None
    ipv6_timeout_seconds: Optional[Any] = None
    trust_all_information: Optional[bool] = None
