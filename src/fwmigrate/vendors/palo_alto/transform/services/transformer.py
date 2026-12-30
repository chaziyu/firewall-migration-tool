"""Unified PAN-OS service and service-group transformer."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from .models import (
    PANDerivedService,
    PANDerivedServiceGroup,
    PANServiceTransformResult,
)
from .predefined import resolve_predefined_services
from .protocols import derive_service_protocols


def transform_services(config: PANOSConfig) -> PANServiceTransformResult:
    """Derive typed protocol, port, group, and predefined service semantics."""
    services = tuple(
        PANDerivedService(
            name=svc.name,
            source_path=svc.source_path,
            source_scope=svc.scope,
            protocols=derive_service_protocols(svc),
            source_order=svc.source_order,
        )
        for svc in config.objects.services
    )
    groups = tuple(
        PANDerivedServiceGroup(
            name=grp.name,
            source_path=grp.source_path,
            source_scope=grp.scope,
            members=tuple(grp.members or ()),
            source_order=grp.source_order,
        )
        for grp in config.objects.service_groups
    )
    return PANServiceTransformResult(
        services=services,
        groups=groups,
        predefined_ports=resolve_predefined_services(config),
    )


__all__ = ["transform_services"]
