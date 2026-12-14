"""Declarative FortiGate source field metadata."""

from __future__ import annotations

from .shared import (
    SECTION_REGISTRY as SECTION_REGISTRY,
    SectionSpec as SectionSpec,
    _SECTION_REGISTRY as _SECTION_REGISTRY,
    _fields as _fields,
    get_section_spec as get_section_spec,
    register_section as register_section,
    registered_sections as registered_sections,
)
from .objects import ADDRESS_SCALAR_FIELDS as ADDRESS_SCALAR_FIELDS
from .security import WAF_CHILD_PATHS as WAF_CHILD_PATHS
from . import network as _network  # noqa: F401
from . import objects as _objects  # noqa: F401
from . import security as _security  # noqa: F401
from . import system as _system  # noqa: F401
from . import vpn as _vpn  # noqa: F401

__all__ = [
    "ADDRESS_SCALAR_FIELDS",
    "SECTION_REGISTRY",
    "SectionSpec",
    "WAF_CHILD_PATHS",
    "_SECTION_REGISTRY",
    "_fields",
    "get_section_spec",
    "register_section",
    "registered_sections",
]
