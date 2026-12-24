"""FortiGate Excel row builders grouped by configuration domain."""

from __future__ import annotations

from .registry import _iter_fortigate_source_inventory_rows, rows_for_sheet

__all__ = ["_iter_fortigate_source_inventory_rows", "rows_for_sheet"]
