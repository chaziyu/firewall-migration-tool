"""Pair-owned Check Point R81 to FortiOS 7.4.6 migration records."""

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class CPFGMigrationDecision:
    key: str
    source_scope: str | None
    source_kind: str
    source_name: str
    target_field: str
    label: str
    value: Any = None
    choices: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class CPFGFinding:
    code: str
    severity: str
    message: str
    source_path: str | None = None
    source_name: str | None = None
    blocking: bool = True


@dataclass(frozen=True, slots=True)
class CPFGPlanItem:
    key: str
    family: str
    section: str
    source_scope: str
    source_name: str
    target_name: str
    target_vdom: str
    settings: tuple[tuple[str, tuple[str, ...]], ...] = ()
    metadata: tuple[tuple[str, Any], ...] = ()
    dependencies: tuple[str, ...] = ()
    blockers: tuple[str, ...] = ()
    source_order: int = 0
    target_disposition: str | None = None
    source_path: str = ""
    source_kind: str = ""


@dataclass(frozen=True, slots=True)
class CPFGMigrationPlan:
    source_scope: str | None
    options: dict[str, Any]
    items: tuple[CPFGPlanItem, ...]
    decisions: tuple[CPFGMigrationDecision, ...]
    findings: tuple[CPFGFinding, ...]
