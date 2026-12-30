"""Registry-driven PAN-OS typed source extraction dispatcher."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from .common import build_named_model
from .context import PANWalkContext
from .registry import (
    PANSectionSpec,
    _bootstrap_domain_sections,
    collection_mappings,
    match_section_spec,
    registered_section_ids,
    registered_typed_collections,
    registered_typed_domains,
)

_bootstrapped = False


def ensure_registry_bootstrapped() -> None:
    """Register all domain section specs once in deterministic order."""
    global _bootstrapped
    if not _bootstrapped:
        _bootstrap_domain_sections()
        _bootstrapped = True


ensure_registry_bootstrapped()


def extract_typed(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    *,
    spec: PANSectionSpec | None = None,
) -> tuple[str, object] | None:
    """Dispatch extraction for ``element`` using the unified section registry."""
    resolved_spec = spec if spec is not None else match_section_spec(path)
    if resolved_spec is None or resolved_spec.classification != "typed":
        return None
    collection_key = resolved_spec.resolved_collection_key
    if collection_key is None:
        return None
    if resolved_spec.extractor is not None:
        model = resolved_spec.extractor(element, path, context, source_order, resolved_spec)
    elif resolved_spec.model_type is not None:
        model = build_named_model(resolved_spec.model_type, element, path, context, source_order, resolved_spec)
    else:
        return None
    return (collection_key, model) if model is not None else None


__all__ = [
    "collection_mappings",
    "ensure_registry_bootstrapped",
    "extract_typed",
    "registered_section_ids",
    "registered_typed_collections",
    "registered_typed_domains",
]
