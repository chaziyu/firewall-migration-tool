"""Explicit extraction ownership for the switching domain."""

from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.binding import (
    ExtractionBinding,
    TypedSourceSpec,
)
from fwmigrate.vendors.fortigate.extraction.switching.fortilink import (
    extract_fortilink_settings,
)
from fwmigrate.vendors.fortigate.extraction.switching.local_switch import (
    extract_physical_switches,
)
from fwmigrate.vendors.fortigate.extraction.switching.policies import (
    extract_switch_8021x_policies,
    extract_switch_lldp_profiles,
    extract_switch_local_access_policies,
    extract_switch_port_policies,
    extract_switch_qos_policies,
    extract_switch_vlan_policies,
)
from fwmigrate.vendors.fortigate.extraction.switching.switch import (
    extract_managed_switches,
    extract_software_switches,
    extract_virtual_switches,
)

BINDINGS = (
    ExtractionBinding(
        binding_id="switching.software_switches",
        order=1,
        domain="switching",
        handler=extract_software_switches,
        projections=(
            TypedSourceSpec("system switch-interface", ("switching", "software_switches"), inventory_order=8),
        ),
    ),
    ExtractionBinding(
        binding_id="switching.virtual_switches",
        order=52,
        domain="switching",
        handler=extract_virtual_switches,
        projections=(
            TypedSourceSpec("system virtual-switch", ("switching", "virtual_switches"), inventory_order=47),
            TypedSourceSpec(
                "system virtual-switch port",
                ("switching", "virtual_switches"),
                nested_fields=("ports",),
                parent_fields=("name",),
                inventory_order=48,
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="switching.physical_switches",
        order=53,
        domain="switching",
        handler=extract_physical_switches,
        projections=(
            TypedSourceSpec("system physical-switch", ("switching", "physical_switches"), inventory_order=49),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="switching.managed_switches",
        order=105,
        domain="switching",
        handler=extract_managed_switches,
        projections=(
            TypedSourceSpec(
                "switch-controller managed-switch",
                ("switching", "managed_switches"),
                object_field="switch_id",
                inventory_order=341,
            ),
            TypedSourceSpec(
                "switch-controller managed-switch ports",
                ("switching", "managed_switches"),
                nested_fields=("ports",),
                parent_fields=("switch_id",),
                object_field="port_name",
                inventory_order=346,
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="switching.fortilink_settings",
        order=106,
        domain="switching",
        handler=extract_fortilink_settings,
        projections=(
            TypedSourceSpec(
                "switch-controller fortilink-settings", ("switching", "fortilink_settings"), inventory_order=342
            ),
            TypedSourceSpec(
                "switch-controller fortilink-settings nac-ports",
                ("switching", "fortilink_settings"),
                nested_fields=("nac_ports",),
                parent_fields=("name",),
                object_field=None,
                inventory_order=343,
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="switching.switch_port_policies",
        order=113,
        domain="switching",
        handler=extract_switch_port_policies,
        projections=(
            TypedSourceSpec(
                "switch-controller port-policy", ("switching", "switch_port_policies"), inventory_order=361
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="switching.switch_8021x_policies",
        order=114,
        domain="switching",
        handler=extract_switch_8021x_policies,
        projections=(
            TypedSourceSpec(
                "switch-controller security-policy 802-1X", ("switching", "switch_8021x_policies"), inventory_order=344
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="switching.switch_local_access_policies",
        order=115,
        domain="switching",
        handler=extract_switch_local_access_policies,
        projections=(
            TypedSourceSpec(
                "switch-controller security-policy local-access",
                ("switching", "switch_local_access_policies"),
                inventory_order=345,
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="switching.switch_lldp_profiles",
        order=116,
        domain="switching",
        handler=extract_switch_lldp_profiles,
        projections=(
            TypedSourceSpec(
                "switch-controller lldp-profile", ("switching", "switch_lldp_profiles"), inventory_order=362
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="switching.switch_qos_policies",
        order=117,
        domain="switching",
        handler=extract_switch_qos_policies,
        projections=(
            TypedSourceSpec(
                "switch-controller qos qos-policy", ("switching", "switch_qos_policies"), inventory_order=363
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="switching.switch_vlan_policies",
        order=118,
        domain="switching",
        handler=extract_switch_vlan_policies,
        projections=(
            TypedSourceSpec(
                "switch-controller vlan-policy", ("switching", "switch_vlan_policies"), inventory_order=364
            ),
        ),
        extended=True,
    ),
)
