"""Shared resolved report data consumed by both UI preview and Excel export."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any


def build_fmc_resolved_views(result: Any) -> dict[str, Any]:
    """Build a single resolved report payload from FTDSourceResult for UI and Excel."""
    config = result.config
    derived = getattr(result, "derived", None)
    meta = config.source_metadata if isinstance(config.source_metadata, dict) else {}

    device_scope = getattr(derived, "device_scope", None)
    object_overrides = getattr(derived, "object_overrides", None)
    acp_inheritance = getattr(derived, "acp_inheritance", None)
    nat_ordering = getattr(derived, "nat_ordering", None)
    completeness = getattr(result, "completeness_dimensions", None)
    accounting = getattr(result, "extraction_accounting", None)

    return {
        "fmc_version": meta.get("fmc_version") or config.version,
        "domain_id": meta.get("domain_id"),
        "domain_name": meta.get("domain_name"),
        "scope": meta.get("scope"),
        "completeness_dimensions": (
            asdict(completeness) if completeness is not None else meta.get("completeness_dimensions", {})
        ),
        "extraction_accounting": (
            asdict(accounting) if accounting is not None else meta.get("extraction_accounting", {})
        ),
        "device_scope": asdict(device_scope) if device_scope is not None else None,
        "object_overrides": asdict(object_overrides) if object_overrides is not None else None,
        "acp_inheritance": asdict(acp_inheritance) if acp_inheritance is not None else None,
        "nat_ordering": asdict(nat_ordering) if nat_ordering is not None else None,
    }
