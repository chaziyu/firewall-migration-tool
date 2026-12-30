"""Shared PAN-OS extraction utilities."""

from __future__ import annotations

from .field_reader import (
    capture_dict,
    entry_list_capture,
    entry_or_member_values,
    flexible_values,
    optional_value,
    read_generic_value,
    value,
    values,
)
from .model_builder import build_named_model, extract_named, extract_structured
from .source_metadata import common_source_kwargs, source_fields, typed_fields
from .unknown_fields import (
    capture_unknown_attributes,
    capture_unknown_children,
    raw_extra,
    structured_xml_capture,
    take_leaf,
)
from .xml_reader import (
    find_entries,
    first_branch,
    non_empty_text,
    scalar_or_member,
    secret_leaf_exists,
    text_or_none,
)

__all__ = [
    "build_named_model",
    "capture_dict",
    "capture_unknown_attributes",
    "capture_unknown_children",
    "common_source_kwargs",
    "entry_list_capture",
    "entry_or_member_values",
    "extract_named",
    "extract_structured",
    "find_entries",
    "first_branch",
    "flexible_values",
    "non_empty_text",
    "optional_value",
    "raw_extra",
    "read_generic_value",
    "scalar_or_member",
    "secret_leaf_exists",
    "source_fields",
    "structured_xml_capture",
    "take_leaf",
    "text_or_none",
    "typed_fields",
    "value",
    "values",
]
