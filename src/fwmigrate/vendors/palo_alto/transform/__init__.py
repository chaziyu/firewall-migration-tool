"""Unified Palo Alto PAN-OS semantic transformation layer."""

from __future__ import annotations

from .builder import build_transformation_result
from .common import (
    PANTransformEvidence,
    ValueOrigin,
    is_standalone_panos_11_1,
    normalize_algorithm_list,
    normalize_bool_flag,
    normalize_port_tokens,
)
from .context import PANTransformationContext
from .effective_values import (
    DEFAULT_SPECS,
    PANDefaultSpec,
    PANEffectiveValue,
    RULE_REFERENCE,
    SERVICE_REFERENCE,
    USER_REFERENCE,
    defaults_for_domain,
    derive_effective_values,
    effective_value,
    predefined_service_ports,
    rule_identity,
)
from .models import PANTransformationResult
from .nat import (
    PANDerivedNAT,
    PANDestinationTranslationSemantics,
    PANNATMatchSemantics,
    PANSourceTranslationSemantics,
    transform_nat,
)
from .objects import (
    PANDerivedSchedule,
    PAN_ADDRESS_TYPE_MAP,
    address_report_values,
    classify_address,
    transform_addresses,
    transform_schedules,
)
from .services import (
    PANDerivedService,
    PANDerivedServiceGroup,
    PANProtocolPortSemantics,
    PANServiceTransformResult,
    transform_services,
)
from .vpn import (
    PANCryptoProposalSemantics,
    PANGlobalProtectSemantics,
    PANIKEGatewaySemantics,
    PANIPsecTunnelSemantics,
    PANProxyIDSemantics,
    PANVPNTransformResult,
    transform_vpn,
)

__all__ = [
    "DEFAULT_SPECS",
    "PANCryptoProposalSemantics",
    "PANDefaultSpec",
    "PANDerivedNAT",
    "PANDerivedSchedule",
    "PANDerivedService",
    "PANDerivedServiceGroup",
    "PANDestinationTranslationSemantics",
    "PANEffectiveValue",
    "PANGlobalProtectSemantics",
    "PANIKEGatewaySemantics",
    "PANIPsecTunnelSemantics",
    "PANNATMatchSemantics",
    "PANProtocolPortSemantics",
    "PANProxyIDSemantics",
    "PANServiceTransformResult",
    "PANSourceTranslationSemantics",
    "PANTransformEvidence",
    "PANTransformationContext",
    "PANTransformationResult",
    "PANVPNTransformResult",
    "PAN_ADDRESS_TYPE_MAP",
    "RULE_REFERENCE",
    "SERVICE_REFERENCE",
    "USER_REFERENCE",
    "ValueOrigin",
    "address_report_values",
    "build_transformation_result",
    "classify_address",
    "defaults_for_domain",
    "derive_effective_values",
    "effective_value",
    "is_standalone_panos_11_1",
    "normalize_algorithm_list",
    "normalize_bool_flag",
    "normalize_port_tokens",
    "predefined_service_ports",
    "rule_identity",
    "transform_addresses",
    "transform_nat",
    "transform_schedules",
    "transform_services",
    "transform_vpn",
]
