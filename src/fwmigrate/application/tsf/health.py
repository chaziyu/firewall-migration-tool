"""Transport-independent TSF health evaluation service."""

from __future__ import annotations

from typing import Any

from fwmigrate.analysis.maintenance.lifecycle import evaluate_paloalto_lifecycle
from fwmigrate.source_reporting.lifecycle import build_paloalto_lifecycle_card


def evaluate_tsf_health(idx: Any) -> dict[str, Any]:
    from fwmigrate.tsf.cli_snapshots import SnapshotCollector
    from fwmigrate.tsf.health import analyze as analyze_health

    snapshots = SnapshotCollector()
    rows, scanned, skipped = analyze_health(idx, snapshots=snapshots)
    lifecycle = None
    panos_row = next(
        (r for r in rows if r.get("Metric") == "PAN-OS version" and r.get("Value") not in ("", "Unknown")),
        None,
    )
    model_row = next(
        (r for r in rows if r.get("Metric") == "Model" and r.get("Value") not in ("", "Unknown")),
        None,
    )
    if panos_row is not None:
        eval_res = evaluate_paloalto_lifecycle(
            panos_row["Value"],
            model_raw=model_row["Value"] if model_row else None,
            is_exact_version=True,
            cache_only=True,
        )
        lifecycle = build_paloalto_lifecycle_card(eval_res)
    return {
        "success": True,
        "rows": rows,
        "scanned": scanned,
        "skipped": skipped,
        "lifecycle": lifecycle,
        "snapshots": snapshots.result(),
    }
