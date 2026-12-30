"""Single-pass builder creating a lazy PANReportDataset per analysis."""

from __future__ import annotations

from typing import Any

from .context import PANReportContext
from .models import PANReportDataset
from .registry import REPORT_SECTIONS_BY_ID


def build_report_dataset(analysis: Any) -> PANReportDataset:
    """Create a lazy, format-neutral PANReportDataset backed by PANReportContext."""
    context = PANReportContext(analysis=analysis)
    return PANReportDataset(context=context, sections=REPORT_SECTIONS_BY_ID)


__all__ = ["build_report_dataset"]
