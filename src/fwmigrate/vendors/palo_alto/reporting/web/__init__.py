"""PAN-OS Web report renderer package."""

from __future__ import annotations

from .renderer import build_panos_preview
from .schema import WEB_SECTION_KEYS

__all__ = ["WEB_SECTION_KEYS", "build_panos_preview"]
