"""Supported directional Cisco ASA to FortiGate (7.4.6) migration pair."""

from .converter import CiscoASAToFortiGatePlanner, plan_migration
from .models import (
    ASAFGMigrationPlan,
    MigrationDecision,
    PlannedItem,
    PlanningStatus,
    TargetAction,
    ValidationStatus,
)
from .options import ASAFGMigrationOptions

__all__ = [
    "ASAFGMigrationOptions",
    "ASAFGMigrationPlan",
    "CiscoASAToFortiGatePlanner",
    "MigrationDecision",
    "PlannedItem",
    "PlanningStatus",
    "TargetAction",
    "ValidationStatus",
    "plan_migration",
]
