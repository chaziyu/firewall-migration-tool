"""Review report builder for Check Point to PAN-OS."""

from dataclasses import asdict


def build_review_report(plan):
    return {
        "pair_id": "checkpoint_to_palo_alto",
        "source_scope": plan.source_scope,
        "items": [
            {
                **asdict(item),
                "settings": dict(item.settings),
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
