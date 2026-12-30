"""Unified PAN-OS NAT rule transformer."""

from __future__ import annotations

from collections.abc import Sequence

from fwmigrate.vendors.palo_alto.model.nat.rule import PANNATRule
from .destination_translation import derive_destination_translation
from .match import derive_nat_match
from .models import PANDerivedNAT
from .source_translation import derive_source_translation


def transform_nat(rules: Sequence[PANNATRule]) -> tuple[PANDerivedNAT, ...]:
    """Derive typed NAT semantics for all configured PAN-OS NAT rules."""
    result: list[PANDerivedNAT] = []
    for rule in rules:
        src = derive_source_translation(rule.source_translation)
        dst = derive_destination_translation(
            rule.destination_translation,
            rule.dynamic_destination_translation,
        )
        refs = (
            *(src.translated_addresses if src else ()),
            *(dst.translated_addresses if dst else ()),
        )
        result.append(
            PANDerivedNAT(
                name=rule.name,
                source_path=rule.source_path,
                source_scope=rule.scope,
                rulebase_position=rule.rulebase_position,
                source_translation_mode=src.mode if src else None,
                destination_translation_mode=dst.mode if dst else None,
                dynamic_destination_mode=dst.distribution if dst else None,
                translated_references=refs,
                source_order=rule.source_order,
                disabled=rule.disabled,
                source_semantics=src,
                destination_semantics=dst,
                match_semantics=derive_nat_match(rule),
            )
        )
    return tuple(result)


__all__ = ["transform_nat"]
