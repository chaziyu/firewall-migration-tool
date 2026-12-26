"""Unified ConversionAdapter for Cisco ASA -> FortiGate 7.4.6."""

from __future__ import annotations

from typing import Any, Mapping

from ..asa_adapter import run_asa_adapter
from ..contracts import ConversionCapability, PairConversionOutcome
from .application.workflow import _build_report
from .capabilities import CAPABILITIES
from .converter import plan_migration
from .design.deterministic import finalize_deterministic_plan
from .options import ASAFGMigrationOptions
from .rendering.cli_writer import render_fortigate_cli
from .validation.ordering import validate_ordering
from .validation.references import validate_references
from .validation.schema import validate_schema


class CiscoASAToFortiGateAdapter:
    pair_id = "cisco_asa_to_fortigate"
    source_vendor = "cisco_asa"
    target_vendor = "fortigate"
    target_version = "7.4.6"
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
            options_cls=ASAFGMigrationOptions,
            plan_fn=plan_migration,
            finalize_fn=finalize_deterministic_plan,
            validate_schema_fn=validate_schema,
            validate_refs_fn=validate_references,
            validate_order_fn=validate_ordering,
            render_fn=render_fortigate_cli,
            report_fn=_build_report,
            target_scope_attr="target_vdom",
        )


__all__ = ["CiscoASAToFortiGateAdapter"]
