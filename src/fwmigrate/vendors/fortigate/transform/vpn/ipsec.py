from __future__ import annotations

from ...model.config import FortiGateConfig
from ...model.vpn.ipsec import FGIPsecPolicyPhase2
from ...relationships.references import ReferenceIndex, build_reference_index
from .models import NormalizedVPNPhase2, VPNSelectorIssue, VPNTransformResult, make_vpn_selector_issue
from .selectors import _selector_range
from ..context import TransformationContext

def normalize_vpn_phase2(
    config: FortiGateConfig,
    *,
    references: ReferenceIndex | None = None,
    context: TransformationContext | None = None,
) -> VPNTransformResult:
    if context is not None:
        references = references or context.references
    references = (
        references
        or build_reference_index(config)
    )

    result = VPNTransformResult()

    for phase2 in [*config.vpn.ipsec_phase2, *config.vpn.ipsec_policy_phase2]:
        local_issues: list[VPNSelectorIssue] = []
        source_groups: list[str] = []
        destination_groups: list[str] = []
        source_groups6: list[str] = []
        destination_groups6: list[str] = []
        vpn_type = "policy-based" if isinstance(phase2, FGIPsecPolicyPhase2) else "route-based"
        source_range = _selector_range(
            phase2,
            selector="source",
            references=references,
            issues=local_issues,
            group_ranges=source_groups,
            context=context,
        )

        destination_range = (
            _selector_range(
                phase2,
                selector="destination",
                references=references,
                issues=local_issues,
                group_ranges=destination_groups,
                context=context,
            )
        )

        source_range6 = _selector_range(
            phase2, selector="source", references=references,
            issues=local_issues, ipv6=True, group_ranges=source_groups6,
            context=context,
        )
        destination_range6 = _selector_range(
            phase2, selector="destination", references=references,
            issues=local_issues, ipv6=True, group_ranges=destination_groups6,
            context=context,
        )

        result.phase2.append(
            NormalizedVPNPhase2(
                name=phase2.name,
                vdom=phase2.vdom,
                phase1name=(
                    phase2.phase1name
                ),
                proposal=tuple(
                    phase2.proposal
                ),
                pfs=phase2.pfs,
                dhgrp=tuple(phase2.dhgrp) if phase2.dhgrp is not None else None,
                keylifeseconds=(
                    phase2.keylifeseconds
                ),
                keylifekbs=(
                    phase2.keylifekbs
                ),
                source_range=source_range,
                destination_range=(
                    destination_range
                ),
                source_range6=source_range6,
                destination_range6=destination_range6,
                vpn_type=vpn_type,
                source_ranges=tuple(source_groups) or ((source_range,) if source_range else ()),
                destination_ranges=tuple(destination_groups) or ((destination_range,) if destination_range else ()),
                source_ranges6=tuple(source_groups6) or ((source_range6,) if source_range6 else ()),
                destination_ranges6=tuple(destination_groups6) or ((destination_range6,) if destination_range6 else ()),
            )
        )
        result.issues.extend(
            make_vpn_selector_issue(item.vdom, item.phase2, item.selector, item.message, vpn_type, code=item.code)
            for item in local_issues
        )

    return result
