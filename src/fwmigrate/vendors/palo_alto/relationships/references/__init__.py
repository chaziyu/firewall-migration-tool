"""PAN-OS reference resolution by configuration domain."""

from __future__ import annotations

from .domains import resolve_references as resolve_references
from .shared import (
    ReferenceIndex as ReferenceIndex,
    build_reference_index as build_reference_index,
)
