"""Review report builder for Check Point to FortiGate."""

from dataclasses import asdict


def build_review_report(plan):
    return {
        "pair_id": "checkpoint_to_fortigate",
        "source_scope": plan.source_scope,
        "items": [
            {
                **asdict(item),
                "settings": {k: list(v) for k, v in item.settings},
                "dependencies": list(item.dependencies),
                "blockers": list(item.blockers),
            }
            for item in plan.items
        ],
        "decisions": [asdict(d) for d in plan.decisions],
        "findings": [asdict(f) for f in plan.findings],
        "offline_export": True,
        "destination_snapshot_compared": False,
        "deployment_available": False,
    }
