"""Typed semantic models for PAN-OS services and service groups."""

from __future__ import annotations

from dataclasses import dataclass

from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope


@dataclass(frozen=True, slots=True)
class PANProtocolPortSemantics:
    protocol: str
    destination_ports: tuple[str, ...] = ()
    source_ports: tuple[str, ...] = ()
    has_override: bool = False


@dataclass(frozen=True, slots=True)
class PANDerivedService:
    name: str | None
    source_path: str
    source_scope: PANSourceScope | None
    protocols: tuple[PANProtocolPortSemantics, ...] = ()
    source_order: int | None = None


@dataclass(frozen=True, slots=True)
class PANDerivedServiceGroup:
    name: str | None
    source_path: str
    source_scope: PANSourceScope | None
    members: tuple[str, ...] = ()
    source_order: int | None = None


@dataclass(frozen=True, slots=True)
class PANServiceTransformResult:
    services: tuple[PANDerivedService, ...] = ()
    groups: tuple[PANDerivedServiceGroup, ...] = ()
    predefined_ports: dict[str, tuple[str, ...]] | None = None


__all__ = [
    "PANDerivedService",
    "PANDerivedServiceGroup",
    "PANProtocolPortSemantics",
    "PANServiceTransformResult",
]
