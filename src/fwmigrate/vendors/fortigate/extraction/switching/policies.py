from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.primitives import (
    extract_named_or_numbered_edits,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.switching.config import FGSwitchingConfig
from fwmigrate.vendors.fortigate.model.switching.policies import (
    FGSwitch8021XPolicy,
    FGSwitchLLDPProfile,
    FGSwitchLocalAccessPolicy,
    FGSwitchPortPolicy,
    FGSwitchQoSPolicy,
    FGSwitchVLANPolicy,
)


def extract_switch_port_policies(index: SectionIndex, config: FGSwitchingConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'switch-controller port-policy', 'switch_port_policies', FGSwitchPortPolicy)


def extract_switch_8021x_policies(index: SectionIndex, config: FGSwitchingConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'switch-controller security-policy 802-1X', 'switch_8021x_policies', FGSwitch8021XPolicy)


def extract_switch_local_access_policies(index: SectionIndex, config: FGSwitchingConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'switch-controller security-policy local-access', 'switch_local_access_policies', FGSwitchLocalAccessPolicy)


def extract_switch_lldp_profiles(index: SectionIndex, config: FGSwitchingConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'switch-controller lldp-profile', 'switch_lldp_profiles', FGSwitchLLDPProfile)


def extract_switch_qos_policies(index: SectionIndex, config: FGSwitchingConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'switch-controller qos qos-policy', 'switch_qos_policies', FGSwitchQoSPolicy)


def extract_switch_vlan_policies(index: SectionIndex, config: FGSwitchingConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'switch-controller vlan-policy', 'switch_vlan_policies', FGSwitchVLANPolicy)
