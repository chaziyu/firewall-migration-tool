"""Backup-config Preventive Maintenance (PM) checklist contracts and vendor dispatch."""

from __future__ import annotations

from datetime import date
from typing import Any

from .contracts import PM_LEGEND, PMChecklistResult, PMChecklistRow
from ...vendors.cisco_asa.maintenance import evaluate_cisco_asa_pm_checklist
from ...vendors.fortigate.maintenance import evaluate_fortigate_pm_checklist
from ...vendors.juniper_srx.maintenance import evaluate_juniper_pm_checklist
from ...vendors.palo_alto.maintenance import evaluate_paloalto_pm_checklist


def evaluate_pm_checklist(
    vendor: str,
    config: Any,
    derived: Any,
    **kwargs: Any,
) -> dict[str, Any]:
    """Dispatch Preventive Maintenance checklist evaluation to the vendor-native evaluator."""
    normalized = (vendor or "").strip().lower()
    if normalized == "fortigate":
        return evaluate_fortigate_pm_checklist(config, derived, **kwargs)
    if normalized == "palo_alto":
        return evaluate_paloalto_pm_checklist(config, derived, **kwargs)
    if normalized == "cisco_asa":
        return evaluate_cisco_asa_pm_checklist(config, derived)
    if normalized == "juniper_srx":
        return evaluate_juniper_pm_checklist(config, derived)
    raise ValueError(f"Unsupported PM checklist vendor: {vendor}")


__all__ = [
    "PM_LEGEND",
    "PMChecklistResult",
    "PMChecklistRow",
    "date",
    "evaluate_cisco_asa_pm_checklist",
    "evaluate_fortigate_pm_checklist",
    "evaluate_juniper_pm_checklist",
    "evaluate_paloalto_pm_checklist",
    "evaluate_pm_checklist",
]
