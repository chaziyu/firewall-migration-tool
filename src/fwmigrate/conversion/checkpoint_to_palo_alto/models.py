"""Pair-owned Check Point R81 to Palo Alto PAN-OS 11.1 migration records."""

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class CPPANMigrationDecision:
    key: str
    source_scope: str | None
    source_kind: str
    source_name: str
    target_field: str
    label: str
    value: Any = None
    choices: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class CPPANFinding:
    code: str
    severity: str
    message: str
    source_path: str | None = None
    source_name: str | None = None
    blocking: bool = True


@dataclass(frozen=True, slots=True)
class CPPANPlanItem:
    key: str
    family: str
    section: str
    source_scope: str
    source_name: str
    target_name: str
    target_vsys: str
    set_paths: tuple[tuple[str, ...], ...] = ()
    settings: tuple[tuple[str, Any], ...] = ()
    dependencies: tuple[str, ...] = ()
    blockers: tuple[str, ...] = ()
    source_order: int = 0
    target_disposition: str | None = None
    source_path: str = ""
    source_kind: str = ""


@dataclass(frozen=True, slots=True)
class CPPANMigrationPlan:
    source_scope: str | None
    options: dict[str, Any]
    items: tuple[CPPANPlanItem, ...]
    decisions: tuple[CPPANMigrationDecision, ...]
    findings: tuple[CPPANFinding, ...]
