"""Server-owned safety result for a specific immutable migration plan."""

from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping

from .models import PANMigrationPlan, PANMigrationStatus
from .plan_dependencies import (
    build_plan_dependency_index, central_nat_groups, expand_plan_dependents,
    item_key, policy_order_predecessors, target_identity,
)
from .target.plan_validation import PANRenderDisposition
from .validation import MigrationValidationResult, validate_plan


@dataclass(frozen=True, slots=True)
class ApprovedPlan:
    plan: PANMigrationPlan
    dispositions: Mapping[str, PANRenderDisposition]
    blockers: Mapping[str, tuple[str, ...]]
    validation: MigrationValidationResult


def approve_plan(plan, *, dependencies=None, predecessors=None, dispositions=None, blockers=None):
    """Bind validation and dependency safety to this plan before serialization."""
    if predecessors is None:
        predecessors = policy_order_predecessors(plan)
    if dependencies is None:
        dependencies = build_plan_dependency_index(plan, None, predecessors=predecessors)
    validation = validate_plan(plan, predecessors=predecessors)
    items = tuple(item for family in (
        'addresses', 'address_groups', 'services', 'service_groups', 'schedules',
        'interfaces', 'zones', 'static_routes', 'dhcp_servers', 'security_rules',
        'nat_rules', 'management_profiles', 'ike_crypto_profiles', 'ipsec_crypto_profiles',
        'ike_gateways', 'ipsec_tunnels',
    ) for item in getattr(plan, family))
    supplied = dispositions or {}
    state = {item_key(item): supplied.get(item_key(item), PANRenderDisposition.CREATE)
             if item.status is PANMigrationStatus.SUPPORTED else PANRenderDisposition.BLOCK
             for item in items}
    reasons = {key: list(values) for key, values in (blockers or {}).items()}
    for item in items:
        key = item_key(item)
        # Held VPN gateways and tunnels are validated separately for review only.
        if item.source_object_type in {'ike_gateway', 'ipsec_tunnel'}:
            state[key] = PANRenderDisposition.BLOCK
        elif target_identity(item) not in validation.renderable_item_keys:
            state[key] = PANRenderDisposition.BLOCK

    # Central NAT is an ordered table. Reuse/configure cannot establish its order.
    for group in central_nat_groups(plan).values():
        held = [item_key(row) for row in group if state[item_key(row)] in {
            PANRenderDisposition.BLOCK, PANRenderDisposition.REUSE, PANRenderDisposition.CONFIGURE}]
        for key in expand_plan_dependents(dependencies, held):
            if key in state:
                state[key] = PANRenderDisposition.BLOCK
                reasons.setdefault(key, []).append('CENTRAL_NAT_DEPENDENCY_BLOCKED')

    initial = [key for key, value in state.items() if value == PANRenderDisposition.BLOCK]
    for key in expand_plan_dependents(dependencies, initial):
        if key in state and state[key] != PANRenderDisposition.BLOCK:
            state[key] = PANRenderDisposition.BLOCK
            reasons.setdefault(key, []).append('DEPENDENCY_BLOCKED')
    return ApprovedPlan(plan, MappingProxyType(state),
                        MappingProxyType({key: tuple(dict.fromkeys(values)) for key, values in reasons.items()}),
                        validation)
