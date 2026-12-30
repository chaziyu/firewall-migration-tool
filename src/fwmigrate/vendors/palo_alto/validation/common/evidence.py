"""Evidence formatting helpers for validation findings."""

from __future__ import annotations

from typing import Any


def format_evidence(**fields: Any) -> str:
    """Format compact, deterministic key=value evidence strings."""
    return "; ".join(f"{key}={value}" for key, value in fields.items() if value is not None and value != "")


__all__ = ["format_evidence"]
