"""Build the FortiGate transformation snapshot from shared relationships."""

from dataclasses import dataclass

from ..address_semantics import AddressSemantics, classify_address
from ..relationships.address_bindings import build_address_binding_index
from .context import TransformationContext, build_transformation_context
from .effective_values import FGEffectiveValue, derive_effective_values
from .fortilink import FortiLinkEvidence, transform_fortilink
from .nat import NormalizedCentralSNAT, NormalizedSourceNAT, transform_central_nat, transform_nat
from .policies import PolicyViewIndex, policy_semantics
from .services import ServiceTransformResult, transform_services
from .vpn import VPNTransformResult, normalize_vpn_phase2
from .vpn.ssl_vpn import transform_ssl_vpn


@dataclass(frozen=True, slots=True)
class TransformationResult:
    context: TransformationContext
    services: ServiceTransformResult
    nat: tuple[NormalizedSourceNAT, ...]
    central_nat: tuple[NormalizedCentralSNAT, ...]
    vpn: VPNTransformResult
    effective_values: tuple[FGEffectiveValue, ...]
    fortilink_evidence: tuple[FortiLinkEvidence, ...]
    ssl_vpn_observations: tuple
    address_semantics: tuple[AddressSemantics, ...]
    address_binding_index: tuple | None
    policy_views: PolicyViewIndex


def transform_config(config, *, references, relationships, topology, interface_topology, source_metadata, source_identities):
    """Evaluate source semantics once for all downstream consumers."""
    values = derive_effective_values(config, source_metadata, source_identities=source_identities)
    context = build_transformation_context(
        config, references=references, relationships=relationships, topology=topology,
        effective_values=values,
    )
    return TransformationResult(
        context=context,
        services=transform_services(config),
        nat=tuple(transform_nat(config, context=context)),
        central_nat=transform_central_nat(config, context=context),
        vpn=normalize_vpn_phase2(config, context=context),
        effective_values=values,
        fortilink_evidence=transform_fortilink(interface_topology, topology, references),
        ssl_vpn_observations=transform_ssl_vpn(config, getattr(source_metadata, "fortios_version", None)),
        address_semantics=tuple(classify_address(item, fortios_version=getattr(source_metadata, "fortios_version", None))
                                for item in config.objects.addresses),
        address_binding_index=build_address_binding_index(config),
        policy_views=PolicyViewIndex((policy, policy_semantics(
            policy, identity=relationships.identity_for(policy), effective_index=context.effective_value_index,
        )) for policy in config.firewall.firewall_policies),
    )
