"""Web report renderer entry point (isolated from Excel rendering)."""

from __future__ import annotations

from typing import Any


def build_panos_preview(
    analysis: Any,
    *,
    defer_details: bool = False,
    detail_section: str | None = None,
) -> dict[str, Any]:
    """Render a PAN-OS Web preview dictionary preserving API contracts and deferred loading."""
    from ...web_report import build_panos_preview as _render_preview

    return _render_preview(
        analysis,
        defer_details=defer_details,
        detail_section=detail_section,
    )


__all__ = ["build_panos_preview"]
