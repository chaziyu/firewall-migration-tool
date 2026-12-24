"""Declarative PAN-OS XML path schema registry."""

from __future__ import annotations

from .shared import (
    PANPathSpec as PANPathSpec,
    _REGISTRY as _REGISTRY,
    _STRUCTURAL_CONTEXT_SEGMENTS as _STRUCTURAL_CONTEXT_SEGMENTS,
    _SUFFIX_INDEX as _SUFFIX_INDEX,
    _SUFFIX_LENGTHS as _SUFFIX_LENGTHS,
    _context_is_supported as _context_is_supported,
    _known_context_segments as _known_context_segments,
    _longest_suffix_match as _longest_suffix_match,
    _spec as _spec,
    get_path_spec as get_path_spec,
    match_path_spec as match_path_spec,
    register_path as register_path,
    registered_paths as registered_paths,
)
from . import network as _network  # noqa: F401
from . import objects as _objects  # noqa: F401
from . import policies as _policies  # noqa: F401
from . import system as _system  # noqa: F401
