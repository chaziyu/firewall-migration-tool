"""PAN-OS XML source extraction package."""

from .context import PANWalkContext, transition_context, walk_pan_source
from .extractor import (
    collection_mappings,
    extract_typed,
    registered_section_ids,
    registered_typed_collections,
    registered_typed_domains,
)
from .registry import (
    PANSectionSpec,
    get_section_spec,
    match_section_spec,
    register_section,
    registered_section_specs,
)

__all__ = [
    "PANSectionSpec",
    "PANWalkContext",
    "collection_mappings",
    "extract_typed",
    "get_section_spec",
    "match_section_spec",
    "register_section",
    "registered_section_ids",
    "registered_section_specs",
    "registered_typed_collections",
    "registered_typed_domains",
    "transition_context",
    "walk_pan_source",
]
