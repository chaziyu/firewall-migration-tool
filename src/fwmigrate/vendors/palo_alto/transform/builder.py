"""Single-pass orchestrator constructing PANTransformationResult per session."""

from __future__ import annotations

from typing import Any

from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from .context import PANTransformationContext
from .effective_values import derive_effective_values
from .models import PANTransformationResult
from .nat import transform_nat
from .objects import transform_addresses, transform_schedules
from .services import transform_services
from .vpn import transform_vpn


def build_transformation_result(
    config: PANOSConfig,
    relationships: Any = None,
) -> PANTransformationResult:
    """Build the immutable PANTransformationResult once per analysis session."""
    context = PANTransformationContext.from_config(config, relationships=relationships)
    return PANTransformationResult(
        nat=transform_nat(context.config.nat.rules),
        vpn=transform_vpn(context.config),
        services=transform_services(context.config),
        addresses=transform_addresses(context.config.objects.addresses),
        schedules=transform_schedules(context.config.objects.schedules),
        effective_values=derive_effective_values(context.config),
    )


__all__ = ["build_transformation_result"]
