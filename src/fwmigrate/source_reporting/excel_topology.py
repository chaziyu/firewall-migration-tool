"""Presentation-only topology ordering and Excel formatting.

Vendor adapters supply resolved scoped identities and parent relationships.
No relationship is inferred from an interface name or a missing parent.
"""
from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache

from openpyxl.cell import WriteOnlyCell
from openpyxl.styles import Alignment, Font

from .cell_values import excel_safe_value
from .fast_xlsx import FastCell, FastWorksheet


@dataclass(frozen=True)
class TopologyStyle:
    depth: int = 0
    kind: str | None = None
    issues: bool = False


class TopologyRow(tuple):
    """Keep a positional report schema while carrying non-column style metadata."""
    def __new__(cls, values, topology):
        row = super().__new__(cls, values)
        row.topology = topology
        return row


def ordered_topology_records(records, identity, parent):
    """Yield original records in stable parent-first order with safe outline depth.

    Duplicates, missing parents and cycles never manufacture a hierarchy.
    All records are retained; cyclic components are emitted flat.
    """
    rows = list(records)
    by_id = defaultdict(list)
    for index, row in enumerate(rows):
        key = identity(row)
        if key is not None:
            by_id[key].append(index)
    parents = {}
    children = defaultdict(list)
    for index, row in enumerate(rows):
        key = identity(row)
        target = parent(row)
        matches = by_id.get(target, ()) if target is not None else ()
        if key is not None and len(by_id[key]) == 1 and len(matches) == 1 and matches[0] != index:
            parents[index] = matches[0]
            children[matches[0]].append(index)
    visited = set()
    for root in range(len(rows)):
        if root in parents:
            continue
        stack = [(root, 0)]
        while stack:
            index, depth = stack.pop()
            if index in visited:
                continue
            visited.add(index)
            yield rows[index], depth
            stack.extend((child, depth + 1) for child in reversed(children[index]))
    for index, row in enumerate(rows):
        if index not in visited:
            yield row, 0


def topology_rows(records, project, *, identity, parent, kind, issues=lambda row: False):
    for row, depth in ordered_topology_records(records, identity, parent):
        yield TopologyRow(project(row), TopologyStyle(depth, kind(row), bool(issues(row))))


def configure_topology_sheet(sheet):
    """Parent summary above children, with all groups initially expanded."""
    sheet.sheet_properties.outlinePr.summaryBelow = False


@lru_cache(maxsize=128)
def _name_style(depth, kind, issues):
    kind = str(kind or "").lower().replace("_", "-").replace(" ", "-")
    aggregate = kind in {"aggregate", "aggregate-ethernet", "redundant-ethernet",
                         "hardware-switch", "hard-switch", "software-switch", "switch",
                         "bond", "port-channel", "etherchannel", "redundant"}
    vlan = kind in {"vlan", "subinterface", "sub-interface", "logical-unit", "unit"}
    color = "B45309" if issues else "2563EB" if aggregate else "7C3AED" if vlan else None
    font = Font(name="Calibri", size=11, bold=aggregate, color=color) if color else None
    return Alignment(horizontal="left", vertical="top", indent=depth, wrap_text=True), font


def style_topology_row(sheet, row_number, headers, values, topology):
    """Apply styles before the existing streaming writer consumes the row."""
    if topology is None:
        return values
    depth = max(0, min(7, int(topology.depth)))
    if depth:
        sheet.row_dimensions[row_number].outlineLevel = depth
        current = sheet.sheet_format.outlineLevelRow or 0
        sheet.sheet_format.outlineLevelRow = max(current, depth)
    identity = next((name for name in ("Name", "Interface") if name in headers), None)
    if identity is None:
        return values
    column = headers.index(identity)
    result = list(values)
    value = result[column]
    if not isinstance(value, str):
        return result
    alignment, font = _name_style(depth, topology.kind, topology.issues)
    # Styled cells bypass native scalar sanitation; sanitize before wrapping.
    value = excel_safe_value(value)
    if isinstance(sheet, FastWorksheet):
        result[column] = FastCell(value, alignment=alignment, font=font)
    else:
        cell = WriteOnlyCell(sheet, value)
        cell.alignment = alignment
        if font is not None:
            cell.font = font
        result[column] = cell
    return result
