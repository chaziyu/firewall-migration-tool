"""Single-pass orchestrator constructing PANTransformationResult per session."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from .effective_values import derive_effective_values
from .models import PANTransformationResult
from .nat import transform_nat
from .objects import transform_addresses, transform_schedules
from .services import transform_services
from .vpn import transform_vpn


def build_transformation_result(
    config: PANOSConfig,
) -> PANTransformationResult:
    """Build the immutable PANTransformationResult once per analysis session."""
    return PANTransformationResult(
        nat=transform_nat(config.nat.rules),
        vpn=transform_vpn(config),
        services=transform_services(config),
        addresses=transform_addresses(config.objects.addresses),
        schedules=transform_schedules(config.objects.schedules),
        effective_values=derive_effective_values(config),
    )


__all__ = ["build_transformation_result"]
