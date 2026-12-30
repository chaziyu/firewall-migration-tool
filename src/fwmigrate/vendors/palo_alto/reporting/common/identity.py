"""Canonical object identity and scope formatting helpers for reporting."""

from __future__ import annotations

from typing import Any

from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity
from ...identity import source_identity


def report_object_identity(item: Any) -> tuple:
    """Return canonical source identity tuple for any PAN-OS configuration object."""
    return source_identity(item)


def report_scope_id(item: Any) -> str:
    """Return stable string scope identity for any PAN-OS object or scope."""
    scope = getattr(item, "scope", None)
    return pan_scope_identity(scope) if scope is not None else "<unscoped>"


__all__ = ["report_object_identity", "report_scope_id"]
