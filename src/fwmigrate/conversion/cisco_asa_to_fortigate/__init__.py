"""Supported directional Cisco ASA to FortiGate (7.4.6) migration pair."""

from .converter import CiscoASAToFortiGatePlanner, convert, plan_migration
from .models import (
    ASAFGConversionResult,
    ASAFGMigrationPlan,
    MigrationDecision,
    PlannedItem,
    PlanningStatus,
    TargetAction,
    ValidationStatus,
)
from .options import ASAFGMigrationOptions

__all__ = [
    "ASAFGConversionResult",
    "ASAFGMigrationOptions",
    "ASAFGMigrationPlan",
    "CiscoASAToFortiGatePlanner",
    "MigrationDecision",
    "PlannedItem",
    "PlanningStatus",
    "TargetAction",
    "ValidationStatus",
    "convert",
    "plan_migration",
]
