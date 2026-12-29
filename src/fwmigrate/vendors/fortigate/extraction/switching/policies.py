from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _simple_edits,
)
from fwmigrate.vendors.fortigate.model.switching.policies import (
    FGSwitch8021XPolicy,
    FGSwitchLLDPProfile,
    FGSwitchLocalAccessPolicy,
    FGSwitchPortPolicy,
    FGSwitchQoSPolicy,
    FGSwitchVLANPolicy,
)


def _extract_selected_switch_port_policies(tree, config):
    _simple_edits(tree, config, 'switch-controller port-policy', 'switch_port_policies', FGSwitchPortPolicy)


def _extract_selected_switch_8021x_policies(tree, config):
    _simple_edits(tree, config, 'switch-controller security-policy 802-1X', 'switch_8021x_policies', FGSwitch8021XPolicy)


def _extract_selected_switch_local_access_policies(tree, config):
    _simple_edits(tree, config, 'switch-controller security-policy local-access', 'switch_local_access_policies', FGSwitchLocalAccessPolicy)


def _extract_selected_switch_lldp_profiles(tree, config):
    _simple_edits(tree, config, 'switch-controller lldp-profile', 'switch_lldp_profiles', FGSwitchLLDPProfile)


def _extract_selected_switch_qos_policies(tree, config):
    _simple_edits(tree, config, 'switch-controller qos qos-policy', 'switch_qos_policies', FGSwitchQoSPolicy)


def _extract_selected_switch_vlan_policies(tree, config):
    _simple_edits(tree, config, 'switch-controller vlan-policy', 'switch_vlan_policies', FGSwitchVLANPolicy)
