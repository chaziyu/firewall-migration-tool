from __future__ import annotations

from dataclasses import dataclass, field as dataclass_field

from .model.config import FortiGateConfig
from .relationships.references.models import owned_vdom
from .relationships.interface_topology import (
    InterfaceTopology,
    build_interface_topology,
)
from .relationships.managed_switch_topology import (
    ManagedSwitchTopology,
    build_managed_switch_topology,
)
from .relationships.references import (
    AdministratorRemoteGroupResolution,
    BrokenReference,
    ReferenceIndex,
    ReferenceKind,
    build_reference_index,
    collect_broken_references,
    resolve_administrator_remote_groups,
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
    fsso_group_evidence: tuple["FSSOGroupEvidence", ...] = ()
    multicast_policy_references: dict[tuple[str, int | None], dict[str, tuple[tuple[str, str], ...]]] = dataclass_field(default_factory=dict)
    native_backup_vdoms: tuple[str, ...] = ()
    vpn_snapshot_records: tuple[tuple[str, str, str], ...] = ()
    native_backup_rejections: tuple[tuple[str, str, str], ...] = ()


@dataclass(frozen=True, slots=True)
class FSSOGroupEvidence:
    name: str
    vdom: str
    server_name: str | None
    server_resolution: str
    user_groups: tuple[str, ...]
    policy_ids: tuple[int, ...]


def _fsso_group_evidence(config: FortiGateConfig, references: ReferenceIndex) -> tuple[FSSOGroupEvidence, ...]:
    result = []
    for group in config.identity.fsso_groups:
        vdom = owned_vdom(group)
        if vdom is None:
            continue
        linked_groups = tuple(
            user_group for user_group in config.identity.user_groups
            if owned_vdom(user_group) == vdom and group.name in (user_group.members or ())
        )
        policies = tuple(sorted({
            policy.policy_id for policy in config.firewall.firewall_policies
            if owned_vdom(policy) == vdom
            and any(user_group.name in (policy.groups or ()) for user_group in linked_groups)
            and policy.policy_id is not None
        }))
        server = references.get(ReferenceKind.FSSO_SERVER, vdom=vdom, name=group.server_name or "") if group.server_name else None
        result.append(FSSOGroupEvidence(
            group.name, vdom, group.server_name,
            "Resolved" if server else ("Not configured" if not group.server_name else "Missing"),
            tuple(item.name for item in linked_groups), policies,
        ))
    return tuple(result)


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
    administrator_remote_groups = resolve_administrator_remote_groups(config, references)
    fsso_group_evidence = _fsso_group_evidence(config, references)
    multicast_policy_references = _multicast_policy_references(config, references)
    effective_values = derive_effective_values(config, source_metadata)

    return DerivedViews(
        references=references,
        broken_references=tuple(
            collect_broken_references(
                config,
                index=references,
            )
        ),
        topology=build_interface_topology(
            config,
            references=references,
            source_metadata=source_metadata,
        ),
        managed_switch_topology=build_managed_switch_topology(config, references),
        administrator_remote_groups=administrator_remote_groups,
        fsso_group_evidence=fsso_group_evidence,
        multicast_policy_references=multicast_policy_references,
        services=transform_services(
            config
        ),
        nat=tuple(
            transform_nat(
                config,
                references=references,
                effective_values=effective_values,
            )
        ),
        vpn=normalize_vpn_phase2(
            config,
            references=references,
        ),
        effective_values=effective_values,
        central_nat=transform_central_nat(config, effective_values=effective_values),
        native_backup_vdoms=getattr(source_metadata, "native_backup_vdoms", ()),
        vpn_snapshot_records=getattr(source_metadata, "vpn_snapshot_records", ()),
        native_backup_rejections=getattr(source_metadata, "native_backup_rejections", ()),
    )
