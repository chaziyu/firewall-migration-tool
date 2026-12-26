"""Unified ConversionAdapter for Cisco ASA -> PAN-OS 11.1."""

from __future__ import annotations

from typing import Any, Mapping

from ..asa_adapter import run_asa_adapter
from ..contracts import ConversionCapability, PairConversionOutcome
from .application.workflow import _build_report
from .capabilities import CAPABILITIES
from .converter import plan_migration
from .design.deterministic import finalize_deterministic_plan
from .options import ASAPAMigrationOptions
from .rendering.set_writer import render_pan_set
from .validation.references import validate_references_and_ordering
from .validation.schema import validate_schema


class CiscoASAToPaloAltoAdapter:
    pair_id = "cisco_asa_to_palo_alto"
    source_vendor = "cisco_asa"
    target_vendor = "palo_alto"
    target_version = "11.1"
    converter_version = "1"

    def capabilities(self) -> tuple[ConversionCapability, ...]:
        return CAPABILITIES

    def convert(
        self,
        analysis: Any,
        *,
        source_digest: str,
        scope: str,
        target_settings: Mapping[str, Any],
        mappings: Mapping[str, Any],
        selected_keys: frozenset[str] | None = None,
        unit_cache: Any | None = None,
        dirty_families: frozenset[str] | None = None,
    ) -> PairConversionOutcome:
        return run_asa_adapter(
            analysis,
            scope=scope,
            target_settings=target_settings,
            mappings=mappings,
            selected_keys=selected_keys,
            options_cls=ASAPAMigrationOptions,
            plan_fn=plan_migration,
            finalize_fn=finalize_deterministic_plan,
            validate_schema_fn=validate_schema,
            validate_refs_fn=validate_references_and_ordering,
            validate_order_fn=None,
            render_fn=render_pan_set,
            report_fn=_build_report,
            target_scope_attr="target_vsys",
        )


__all__ = ["CiscoASAToPaloAltoAdapter"]
