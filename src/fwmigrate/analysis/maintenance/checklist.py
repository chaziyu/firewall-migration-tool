"""Backup-config Preventive Maintenance (PM) checklist contracts and vendor dispatch."""

from __future__ import annotations

from datetime import date
from importlib import import_module
from typing import TYPE_CHECKING, Any

from .contracts import PM_LEGEND, PMChecklistResult, PMChecklistRow

if TYPE_CHECKING:
    from fwmigrate.vendors.cisco_asa.maintenance import evaluate_cisco_asa_pm_checklist
    from fwmigrate.vendors.fortigate.maintenance import evaluate_fortigate_pm_checklist
    from fwmigrate.vendors.juniper_srx.maintenance import evaluate_juniper_pm_checklist
    from fwmigrate.vendors.palo_alto.maintenance import evaluate_paloalto_pm_checklist

_VENDOR_EVALUATORS: dict[str, tuple[str, str]] = {
    "evaluate_cisco_asa_pm_checklist": (
        "...vendors.cisco_asa.maintenance",
        "evaluate_cisco_asa_pm_checklist",
    ),
    "evaluate_fortigate_pm_checklist": (
        "...vendors.fortigate.maintenance",
        "evaluate_fortigate_pm_checklist",
    ),
    "evaluate_juniper_pm_checklist": (
        "...vendors.juniper_srx.maintenance",
        "evaluate_juniper_pm_checklist",
    ),
    "evaluate_paloalto_pm_checklist": (
        "...vendors.palo_alto.maintenance",
        "evaluate_paloalto_pm_checklist",
    ),
}


def __getattr__(name: str) -> Any:
    target = _VENDOR_EVALUATORS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    value = getattr(import_module(module_name, __package__), attr_name)
    globals()[name] = value
    return value


def evaluate_pm_checklist(
    vendor: str,
    config: Any,
    derived: Any,
    **kwargs: Any,
) -> dict[str, Any]:
    """Dispatch Preventive Maintenance checklist evaluation to the vendor-native evaluator."""
    normalized = (vendor or "").strip().lower()
    if normalized == "fortigate":
        from fwmigrate.vendors.fortigate.maintenance import evaluate_fortigate_pm_checklist

        return evaluate_fortigate_pm_checklist(config, derived, **kwargs)
    if normalized == "palo_alto":
        from fwmigrate.vendors.palo_alto.maintenance import evaluate_paloalto_pm_checklist

        return evaluate_paloalto_pm_checklist(config, derived, **kwargs)
    if normalized == "cisco_asa":
        from fwmigrate.vendors.cisco_asa.maintenance import evaluate_cisco_asa_pm_checklist

        return evaluate_cisco_asa_pm_checklist(config, derived)
    if normalized == "juniper_srx":
        from fwmigrate.vendors.juniper_srx.maintenance import evaluate_juniper_pm_checklist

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
