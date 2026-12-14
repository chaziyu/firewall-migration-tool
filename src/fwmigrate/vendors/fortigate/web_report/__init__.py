"""FortiGate web report presentation builders."""

from .builder import build_web_report
from .sections import _interface_topology_rows
from .shared import (
    _sanitize_pre_sanitized_field,
    _source_rows,
    classify_source_evidence,
)

__all__ = [
    "build_web_report",
    "classify_source_evidence",
    "_interface_topology_rows",
    "_sanitize_pre_sanitized_field",
    "_source_rows",
]
