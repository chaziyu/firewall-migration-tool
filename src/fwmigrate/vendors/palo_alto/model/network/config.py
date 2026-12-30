from __future__ import annotations

from pydantic import BaseModel, Field

from .dhcp import PANDHCPServer
from .interface import PANInterface, PANInterfaceImport, PANInterfaceUnit
from .management_profile import PANInterfaceManagementProfile
from .profiles import (
    PANBFDProfile,
    PANDNSProxy,
    PANGRETunnel,
    PANLLDPProfile,
    PANMonitorProfile,
)
from .qos import PANQoSInterface, PANQoSProfile
from .sdwan import (
    PANSDWANErrorCorrectionProfile,
    PANSDWANInterfaceProfile,
    PANSDWANPathQualityProfile,
    PANSDWANRule,
    PANSDWANSaaSQualityProfile,
    PANSDWANTrafficDistributionProfile,
)
from .virtual_wire import PANVirtualWire
from .vlan import PANVLAN
from .zone import PANZone, PANZoneProtectionProfile


class PANNetworkConfig(BaseModel):
    """Aggregate of extracted PAN-OS network domain source models."""

    interfaces: list[PANInterface] = Field(default_factory=list)
    interface_imports: list[PANInterfaceImport] = Field(default_factory=list)
    interface_units: list[PANInterfaceUnit] = Field(default_factory=list)
    management_profiles: list[PANInterfaceManagementProfile] = Field(default_factory=list)
    zones: list[PANZone] = Field(default_factory=list)
    zone_protection_profiles: list[PANZoneProtectionProfile] = Field(default_factory=list)
    dhcp_servers: list[PANDHCPServer] = Field(default_factory=list)
    vlans: list[PANVLAN] = Field(default_factory=list)
    virtual_wires: list[PANVirtualWire] = Field(default_factory=list)
    gre_tunnels: list[PANGRETunnel] = Field(default_factory=list)
    dns_proxies: list[PANDNSProxy] = Field(default_factory=list)
    qos_interfaces: list[PANQoSInterface] = Field(default_factory=list)
    qos_profiles: list[PANQoSProfile] = Field(default_factory=list)
    monitor_profiles: list[PANMonitorProfile] = Field(default_factory=list)
    lldp_profiles: list[PANLLDPProfile] = Field(default_factory=list)
    bfd_profiles: list[PANBFDProfile] = Field(default_factory=list)
    sdwan_interface_profiles: list[PANSDWANInterfaceProfile] = Field(default_factory=list)
    sdwan_path_quality_profiles: list[PANSDWANPathQualityProfile] = Field(default_factory=list)
    sdwan_traffic_distribution_profiles: list[PANSDWANTrafficDistributionProfile] = Field(default_factory=list)
    sdwan_saas_quality_profiles: list[PANSDWANSaaSQualityProfile] = Field(default_factory=list)
    sdwan_error_correction_profiles: list[PANSDWANErrorCorrectionProfile] = Field(default_factory=list)
    sdwan_rules: list[PANSDWANRule] = Field(default_factory=list)
