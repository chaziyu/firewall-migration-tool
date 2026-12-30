"""Canonical, ordered enumeration of configured FortiGate references."""

from __future__ import annotations

from typing import Any

from ...model.config import FortiGateConfig
from ..topology.context import TopologyBuildContext, build_topology_context
from .rules.common import ReferenceOccurrence, ReferenceOccurrenceBuilder
from .rules.automation import enumerate_stitch_references
from .rules.firewall import (
    enumerate_dos_policies,
    enumerate_firewall_policies,
    enumerate_proxy_policies,
    enumerate_shaping_policies,
)
from .rules.identity import (
    enumerate_authentication_rules,
    enumerate_kerberos_keytabs,
    enumerate_local_users,
    enumerate_nac_policies,
    enumerate_user_groups,
)
from .rules.nat import (
    enumerate_central_snat,
    enumerate_ipv4_vip_group_interfaces,
    enumerate_ipv6_vip_groups,
    enumerate_vips,
)
from .rules.network import enumerate_dhcp_servers, enumerate_interfaces
from .rules.objects import enumerate_object_groups
from .rules.routing import enumerate_policy_routes, enumerate_static_routes
from .rules.sdwan import enumerate_sdwan_references
from .rules.security import (
    enumerate_auth_policies,
    enumerate_dlp_profiles_and_dependencies,
    enumerate_profile_groups,
)
from .rules.switching import enumerate_managed_switches, enumerate_switch_port_policies
from .rules.system import enumerate_administrators, enumerate_sniffers
from .rules.vpn import enumerate_ipsec_policy_phase2, enumerate_ipsec_tunnels
from .rules.wireless import enumerate_vaps, enumerate_wtps


def iter_reference_occurrences(
    config: FortiGateConfig,
    *,
    context: Any,
    topology_context: TopologyBuildContext | None = None,
) -> tuple[ReferenceOccurrence, ...]:
    """Enumerate configured references in the exact legacy collector order."""
    topology = (
        topology_context
        if topology_context is not None
        else build_topology_context(config)
    )
    builder = ReferenceOccurrenceBuilder(config, context, topology)
    enumerate_interfaces(builder)
    enumerate_object_groups(builder)
    enumerate_central_snat(builder)
    enumerate_firewall_policies(builder)
    enumerate_shaping_policies(builder)
    enumerate_dos_policies(builder)
    enumerate_profile_groups(builder)
    enumerate_proxy_policies(builder)
    enumerate_auth_policies(builder)
    enumerate_dlp_profiles_and_dependencies(builder)
    enumerate_stitch_references(builder)
    enumerate_policy_routes(builder)
    enumerate_local_users(builder)
    enumerate_user_groups(builder)
    enumerate_kerberos_keytabs(builder)
    enumerate_vaps(builder)
    enumerate_nac_policies(builder)
    enumerate_wtps(builder)
    enumerate_switch_port_policies(builder)
    enumerate_managed_switches(builder)
    enumerate_sniffers(builder)
    enumerate_authentication_rules(builder)
    enumerate_ipsec_tunnels(builder)
    enumerate_sdwan_references(builder)
    enumerate_administrators(builder)
    enumerate_static_routes(builder)
    enumerate_ipsec_policy_phase2(builder)
    enumerate_dhcp_servers(builder)
    enumerate_ipv6_vip_groups(builder)
    enumerate_vips(builder)
    enumerate_ipv4_vip_group_interfaces(builder)
    return tuple(builder.occurrences)
