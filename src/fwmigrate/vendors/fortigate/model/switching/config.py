from __future__ import annotations

from pydantic import BaseModel, Field

from .fortilink import FGFortiLinkSettings
from .local_switch import FGPhysicalSwitch, FGSoftwareSwitch, FGVirtualSwitch
from .managed_switch import FGManagedSwitch
from .policies import FGSwitch8021XPolicy, FGSwitchLLDPProfile, FGSwitchLocalAccessPolicy, FGSwitchPortPolicy, FGSwitchQoSPolicy, FGSwitchVLANPolicy


class FGSwitchingConfig(BaseModel):
    """Own the switching source collections."""

    software_switches: list[FGSoftwareSwitch] = Field(default_factory=list)
    virtual_switches: list[FGVirtualSwitch] = Field(default_factory=list)
    physical_switches: list[FGPhysicalSwitch] = Field(default_factory=list)
    managed_switches: list[FGManagedSwitch] = Field(default_factory=list)
    fortilink_settings: list[FGFortiLinkSettings] = Field(default_factory=list)
    switch_port_policies: list[FGSwitchPortPolicy] = Field(default_factory=list)
    switch_8021x_policies: list[FGSwitch8021XPolicy] = Field(default_factory=list)
    switch_local_access_policies: list[FGSwitchLocalAccessPolicy] = Field(default_factory=list)
    switch_lldp_profiles: list[FGSwitchLLDPProfile] = Field(default_factory=list)
    switch_qos_policies: list[FGSwitchQoSPolicy] = Field(default_factory=list)
    switch_vlan_policies: list[FGSwitchVLANPolicy] = Field(default_factory=list)
