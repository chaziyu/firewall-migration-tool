"""Shared status, row formatting, and summary helpers for Preventive Maintenance checks."""

from __future__ import annotations

from typing import Any

from .contracts import PMChecklistRow


def is_disabled(status: Any) -> bool:
    return str(status or "").strip().lower() in {"disable", "disabled", "down"}


def is_yes(value: Any) -> bool:
    return str(value or "").strip().lower() in {"yes", "true", "1"}


def make_pm_row(
    no: str,
    category: str,
    task: str,
    status: str,
    finding: str,
    guidance: str,
) -> PMChecklistRow:
    return {
        "no": no,
        "category": category,
        "task": task,
        "status": status,
        "finding": finding,
        "guidance": guidance,
    }


def summarize_pm_rows(rows: list[PMChecklistRow]) -> dict[str, int]:
    counts = {"pass": 0, "warn": 0, "fail": 0, "info": 0, "total": len(rows)}
    for row in rows:
        key = row["status"].strip().lower()
        if key in counts:
            counts[key] += 1
    return counts
