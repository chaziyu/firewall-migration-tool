"""Common analytical contracts and legend metadata for Preventive Maintenance evaluation."""

from __future__ import annotations

from typing import TypedDict

PM_LEGEND: list[dict[str, str]] = [
    {"label": "Pass (green)", "variant": "success"},
    {"label": "Info (blue)", "variant": "info"},
    {"label": "Warn (amber)", "variant": "warn"},
    {"label": "Fail (red)", "variant": "danger"},
]


class PMChecklistRow(TypedDict):
    """Normalized Preventive Maintenance checklist finding row."""

    no: str
    category: str
    task: str
    status: str
    finding: str
    guidance: str


class PMChecklistResult(TypedDict):
    """Normalized Preventive Maintenance evaluation payload."""

    vendor: str
    vendor_label: str
    hostname: str
    subtitle: str
    rows: list[PMChecklistRow]
    summary: dict[str, int]
    legend: list[dict[str, str]]
