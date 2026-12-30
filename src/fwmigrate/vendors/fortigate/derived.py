from __future__ import annotations

from dataclasses import dataclass, field as dataclass_field

from .model.config import FortiGateConfig
from .relationships.references.scope import owned_vdom
from .relationships.topology.interfaces import (
    InterfaceTopology,
    build_interface_topology,
)
from .relationships.topology.managed_switches import (
    ManagedSwitchTopology,
    build_managed_switch_topology,
)
from .relationships.topology.context import TopologyBuildContext, build_topology_context
from .relationships.identity import (
    FSSOGroupEvidence as _FSSOGroupEvidence,
    build_fsso_group_evidence,
    resolve_administrator_remote_groups,
)
from .relationships.dependencies import RelationshipContext, build_relationship_context
from .relationships.references import (
    AdministratorRemoteGroupResolution,
    BrokenReference,
    ReferenceIndex,
    ReferenceKind,
    build_reference_index,
    collect_broken_references,
)
from .transform.nat import (
    NormalizedSourceNAT,
    transform_nat,
    NormalizedCentralSNAT,
    transform_central_nat,
)
from .transform.services import (
    ServiceTransformResult,
    transform_services,
)
from .transform.vpn import (
    VPNTransformResult,
    normalize_vpn_phase2,
)
from .transform.effective_values import FGEffectiveValue, derive_effective_values
from .transform.context import TransformationContext, build_transformation_context


@dataclass(frozen=True, slots=True)
class DerivedViews:
    references: ReferenceIndex
    broken_references: tuple[BrokenReference, ...]
    topology: InterfaceTopology
    managed_switch_topology: ManagedSwitchTopology
    administrator_remote_groups: dict[tuple[str, str], AdministratorRemoteGroupResolution]

    services: ServiceTransformResult

    nat: tuple[NormalizedSourceNAT, ...]

    vpn: VPNTransformResult
    effective_values: tuple[FGEffectiveValue, ...] = ()
    central_nat: tuple[NormalizedCentralSNAT, ...] = ()
    fsso_group_evidence: tuple[_FSSOGroupEvidence, ...] = ()
    multicast_policy_references: dict[tuple[str, int | None], dict[str, tuple[tuple[str, str], ...]]] = dataclass_field(default_factory=dict)
    native_backup_vdoms: tuple[str, ...] = ()
    vpn_snapshot_records: tuple[tuple[str, str, str], ...] = ()
    native_backup_rejections: tuple[tuple[str, str, str], ...] = ()
    relationship_context: RelationshipContext | None = dataclass_field(
        default=None,
        repr=False,
        compare=False,
        metadata={"snapshot": False},
    )
    topology_context: TopologyBuildContext | None = dataclass_field(
        default=None,
        repr=False,
        compare=False,
        metadata={"snapshot": False},
    )
    transformation_context: TransformationContext | None = dataclass_field(
        default=None,
        repr=False,
        compare=False,
        metadata={"snapshot": False},
    )


def _multicast_policy_references(config: FortiGateConfig, references: ReferenceIndex):
    result = {}
    source_kinds = (ReferenceKind.ADDRESS, ReferenceKind.ADDRESS_GROUP, ReferenceKind.WILDCARD_FQDN, ReferenceKind.EXTERNAL_ADDRESS)
    for policy in config.firewall.multicast_policies:
        vdom = owned_vdom(policy)
        if vdom is None:
            continue
        result[(vdom, policy.policy_id)] = {
            "srcaddr": tuple((name, "Resolved" if references.resolve_any(vdom=vdom, name=name, kinds=source_kinds) else "Missing") for name in (policy.srcaddr or ())),
            "dstaddr": tuple((name, "Resolved" if references.resolve_any(vdom=vdom, name=name, kinds=(ReferenceKind.MULTICAST_ADDRESS,)) else "Missing") for name in (policy.dstaddr or ())),
        }
    return result


def build_derived_views(
    config: FortiGateConfig,
    *, source_metadata=None,
) -> DerivedViews:
    references = build_reference_index(
        config
    )
    topology_context = build_topology_context(config)
    relationship_context = build_relationship_context(
        config,
        references,
        topology_context=topology_context,
    )
    interface_topology = build_interface_topology(
        config,
        references=references,
        source_metadata=source_metadata,
        topology_context=topology_context,
    )
    topology_context.bind_interface_topology(interface_topology)
    managed_switch_topology = build_managed_switch_topology(
        config,
        references,
        topology_context=topology_context,
    )
    administrator_remote_groups = resolve_administrator_remote_groups(config, references)
    fsso_group_evidence = build_fsso_group_evidence(config, references, relationship_context)
    multicast_policy_references = _multicast_policy_references(config, references)
    effective_values = derive_effective_values(config, source_metadata)
    transformation_context = build_transformation_context(
        config,
        references=references,
        relationships=relationship_context,
        topology=topology_context,
        effective_values=effective_values,
    )

    return DerivedViews(
        references=references,
        broken_references=tuple(
            collect_broken_references(
                config,
                index=references,
                context=relationship_context,
            )
        ),
        topology=interface_topology,
        managed_switch_topology=managed_switch_topology,
        administrator_remote_groups=administrator_remote_groups,
        fsso_group_evidence=fsso_group_evidence,
        multicast_policy_references=multicast_policy_references,
        services=transform_services(
            config,
            context=transformation_context,
        ),
        nat=tuple(
            transform_nat(
                config,
                references=references,
                effective_values=effective_values,
                topology_context=topology_context,
                context=transformation_context,
            )
        ),
        vpn=normalize_vpn_phase2(
            config,
            references=references,
            context=transformation_context,
        ),
        effective_values=effective_values,
        central_nat=transform_central_nat(
            config,
            effective_values=effective_values,
            context=transformation_context,
        ),
        native_backup_vdoms=getattr(source_metadata, "native_backup_vdoms", ()),
        vpn_snapshot_records=getattr(source_metadata, "vpn_snapshot_records", ()),
        native_backup_rejections=getattr(source_metadata, "native_backup_rejections", ()),
        relationship_context=relationship_context,
        topology_context=topology_context,
        transformation_context=transformation_context,
    )
