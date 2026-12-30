"""Typed semantic models for PAN-OS NAT rules."""

from __future__ import annotations

from dataclasses import dataclass

from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope


@dataclass(frozen=True, slots=True)
class PANSourceTranslationSemantics:
    mode: str | None = None
    translated_addresses: tuple[str, ...] = ()
    interface: str | None = None
    interface_ip: str | None = None
    bidirectional: bool | None = None
    has_fallback: bool = False


@dataclass(frozen=True, slots=True)
class PANDestinationTranslationSemantics:
    mode: str | None = None
    translated_addresses: tuple[str, ...] = ()
    translated_port: str | None = None
    distribution: str | None = None
    dns_rewrite_enabled: str | None = None
    dns_rewrite_direction: str | None = None


@dataclass(frozen=True, slots=True)
class PANNATMatchSemantics:
    from_zones: tuple[str, ...] = ()
    to_zones: tuple[str, ...] = ()
    to_interface: str | None = None
    source: tuple[str, ...] = ()
    destination: tuple[str, ...] = ()
    service: str | None = None
    nat_type: str | None = None


@dataclass(frozen=True, slots=True)
class PANDerivedNAT:
    name: str | None
    source_path: str
    source_scope: PANSourceScope | None
    rulebase_position: str | None
    source_translation_mode: str | None
    destination_translation_mode: str | None
    dynamic_destination_mode: str | None
    translated_references: tuple[str, ...]
    source_order: int | None
    disabled: str | None = None
    source_semantics: PANSourceTranslationSemantics | None = None
    destination_semantics: PANDestinationTranslationSemantics | None = None
    match_semantics: PANNATMatchSemantics | None = None


__all__ = [
    "PANDerivedNAT",
    "PANDestinationTranslationSemantics",
    "PANNATMatchSemantics",
    "PANSourceTranslationSemantics",
]
