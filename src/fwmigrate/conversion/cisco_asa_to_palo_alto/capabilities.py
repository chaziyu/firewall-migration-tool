"""Executable capability provider for Cisco ASA -> PAN-OS 11.1."""

from __future__ import annotations

from typing import Any, Mapping

from ..asa_provider import finalize_asa_units, make_asa_family_handler
from ..contracts import AssembledOutput, ConversionCapability, UnitResult
from .converter import plan_migration
from .design.deterministic import finalize_deterministic_plan
from .options import ASAPAMigrationOptions
from .rendering.set_writer import render_pan_set
from .validation.references import validate_references_and_ordering
from .validation.schema import validate_schema

FULL = frozenset({"full"})
FULL_ADDR = frozenset({"full", "addresses", "objects"})
FULL_SVC = frozenset({"full", "services", "objects"})

CAPABILITIES: tuple[ConversionCapability, ...] = (
    ConversionCapability("addresses", "network_objects", "ASA network objects and groups", handler=make_asa_family_handler("addresses", options_cls=ASAPAMigrationOptions, plan_fn=plan_migration), cache_boundary="atomic_group", scopes=FULL_ADDR, global_mapping_keys=("source_context", "target_vsys", "virtual_router"), display_name="Network Objects"),
    ConversionCapability("services", "service_objects", "ASA service objects and groups", handler=make_asa_family_handler("services", options_cls=ASAPAMigrationOptions, plan_fn=plan_migration), cache_boundary="atomic_group", scopes=FULL_SVC, global_mapping_keys=("source_context", "target_vsys", "virtual_router"), display_name="Service Objects"),
    ConversionCapability("policies", "access_lists", "ASA routed interfaces, routes, NAT, and ordered ACL policies", handler=make_asa_family_handler("policies", options_cls=ASAPAMigrationOptions, plan_fn=plan_migration), required_mappings=("interface_map", "zone_map"), dependencies=("addresses", "services"), cache_boundary="atomic_group", scopes=FULL, global_mapping_keys=("source_context", "target_vsys", "virtual_router"), display_name="Topology, NAT & Policies"),
)


class CiscoASAToPaloAltoProvider:
    pair_id = "cisco_asa_to_palo_alto"
    source_vendor = "cisco_asa"
    target_vendor = "palo_alto"
    target_version = "11.1"
    converter_version = "2"

    def capabilities(self) -> tuple[ConversionCapability, ...]:
        return CAPABILITIES

    def finalize(
        self,
        unit_results: Mapping[str, UnitResult],
        *,
        analysis: Any,
        source_digest: str,
        scope: str,
        target_settings: Mapping[str, Any],
        mappings: Mapping[str, Any],
        selected_keys: frozenset[str] | None,
    ) -> AssembledOutput:
        return finalize_asa_units(
            unit_results,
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
            target_scope_attr="target_vsys",
            config=getattr(analysis, "config", analysis),
            derived=getattr(analysis, "derived", None),
        )


__all__ = ["CAPABILITIES", "CiscoASAToPaloAltoProvider"]
