"""Domain-organized, format-neutral PAN-OS report projections."""

from __future__ import annotations

from .certificates import project_certificates
from .collections import project_source_collection
from .diagnostics import (
    project_findings,
    project_source_inventory,
    project_unresolved_references,
)
from .firewall import project_security_policies
from .identity import project_local_users
from .logging import project_log_profiles
from .nat import project_nat_rules
from .network import project_interfaces, project_zones
from .objects import (
    project_address_groups,
    project_addresses,
    project_schedules,
    project_services,
    project_tags,
)
from .panorama import project_panorama_scopes
from .routing import project_static_routes
from .security import project_security_profile_groups
from .summary import project_summary
from .system import project_administrators
from .vpn import project_ike_gateways, project_vpn_tunnels

__all__ = [
    "project_address_groups",
    "project_addresses",
    "project_administrators",
    "project_certificates",
    "project_findings",
    "project_ike_gateways",
    "project_interfaces",
    "project_local_users",
    "project_source_collection",
    "project_log_profiles",
    "project_nat_rules",
    "project_panorama_scopes",
    "project_schedules",
    "project_security_policies",
    "project_security_profile_groups",
    "project_services",
    "project_tags",
    "project_source_inventory",
    "project_static_routes",
    "project_summary",
    "project_unresolved_references",
    "project_vpn_tunnels",
    "project_zones",
]
