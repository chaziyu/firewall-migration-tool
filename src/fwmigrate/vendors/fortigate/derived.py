from __future__ import annotations

from dataclasses import dataclass, field as dataclass_field

from .model.config import FortiGateConfig
from .extraction.coverage import TypedSourceInventory, TypedSourceIdentityIndex
from .extraction.result import ExtractionResult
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
    build_reference_index,
    collect_broken_references,
)
from .transform.nat import (
    NormalizedSourceNAT,
    NormalizedCentralSNAT,
)
from .transform.services import (
    ServiceTransformResult,
)
from .transform.vpn import (
    VPNTransformResult,
)
from .transform.effective_values import FGEffectiveValue
from .transform.context import TransformationContext
from .transform.transformer import transform_config
from .transform.policies import PolicySemanticView, PolicyViewIndex
from .policy_lookup import PolicyLookupCache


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
    typed_source_inventory: TypedSourceInventory | None = dataclass_field(
        default=None, repr=False, compare=False, metadata={"snapshot": False},
    )
    typed_source_identity_index: TypedSourceIdentityIndex | None = dataclass_field(
        default=None, repr=False, compare=False, metadata={"snapshot": False},
    )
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
    fortilink_evidence: tuple = dataclass_field(default=(), repr=False, compare=False, metadata={"snapshot": False})
    ssl_vpn_observations: tuple = dataclass_field(default=((), ()), repr=False, compare=False, metadata={"snapshot": False})
    address_semantics: tuple = dataclass_field(default=(), repr=False, compare=False, metadata={"snapshot": False})
    address_binding_index: tuple | None = dataclass_field(default=None, repr=False, compare=False, metadata={"snapshot": False})
    policy_lookup_cache: PolicyLookupCache | None = dataclass_field(default=None, repr=False, compare=False, metadata={"snapshot": False})
    policy_views: PolicyViewIndex | None = dataclass_field(default=None, repr=False, compare=False, metadata={"snapshot": False})

    def policy_view(self, policy) -> PolicySemanticView:
        if self.policy_views is None:
            raise ValueError("Policy views require an analyzed FortiGate configuration")
        return self.policy_views.get(policy)


def _multicast_policy_references(config: FortiGateConfig, relationships: RelationshipContext):
    result = {}
    for policy in config.firewall.multicast_policies:
        vdom = owned_vdom(policy)
        if vdom is None:
            continue
        occurrences = relationships.occurrences_from(policy)
        result[(vdom, policy.policy_id)] = {
            field: tuple(
                (item.reference, relationships.resolve_occurrence(item).status.value)
                for item in occurrences if item.source_field == field
            )
            for field in ("srcaddr", "dstaddr")
        }
    return result


def build_derived_views(extracted: ExtractionResult) -> DerivedViews:
    """Build downstream views from the authoritative extraction snapshot."""
    config = extracted.config
    source_metadata = extracted.source_metadata
    typed_inventory = extracted.typed_inventory
    typed_identity_index = extracted.identity_index
    source_identities = extracted.model_identity_index
    references = build_reference_index(
        config, source_identities=source_identities,
    )
    topology_context = build_topology_context(config)
    relationship_context = build_relationship_context(
        config,
        references,
        topology_context=topology_context,
        source_identities=source_identities,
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
    multicast_policy_references = _multicast_policy_references(config, relationship_context)
    transformed = transform_config(
        config,
        references=references,
        relationships=relationship_context,
        topology=topology_context,
        interface_topology=interface_topology,
        source_metadata=source_metadata,
        source_identities=source_identities,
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
        services=transformed.services,
        nat=transformed.nat,
        vpn=transformed.vpn,
        effective_values=transformed.effective_values,
        fortilink_evidence=transformed.fortilink_evidence,
        ssl_vpn_observations=transformed.ssl_vpn_observations,
        address_semantics=transformed.address_semantics,
        address_binding_index=transformed.address_binding_index,
        policy_lookup_cache=PolicyLookupCache(config),
        policy_views=transformed.policy_views,
        central_nat=transformed.central_nat,
        native_backup_vdoms=getattr(source_metadata, "native_backup_vdoms", ()),
        vpn_snapshot_records=getattr(source_metadata, "vpn_snapshot_records", ()),
        native_backup_rejections=getattr(source_metadata, "native_backup_rejections", ()),
        relationship_context=relationship_context,
        topology_context=topology_context,
        transformation_context=transformed.context,
        typed_source_inventory=typed_inventory,
        typed_source_identity_index=typed_identity_index,
    )
