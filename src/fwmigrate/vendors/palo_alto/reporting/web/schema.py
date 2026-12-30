"""Web report section schema derived from the unified report section registry."""

from __future__ import annotations

from ..registry import REPORT_SECTIONS

WEB_SECTION_KEYS: dict[str, str] = {
    spec.section_id: spec.web_key for spec in REPORT_SECTIONS if spec.web_key
}

__all__ = ["WEB_SECTION_KEYS"]
