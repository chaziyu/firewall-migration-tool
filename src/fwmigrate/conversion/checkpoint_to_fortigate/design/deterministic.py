"""Bind Check Point to FortiGate approvals to source, options, dependencies, and .conf bytes."""

from dataclasses import asdict
import hashlib
import json
import math
import time
import uuid

from ..plan_dependencies import dispositions
from ..rendering.fortigate import FGCLIRenderer


PAIR = {"pair_id": "checkpoint_to_fortigate", "source_vendor": "checkpoint", "target_vendor": "fortigate"}
DRAFT_TYPE = "checkpoint_to_fortigate_draft_v1"
APPROVAL_TYPE = "checkpoint_to_fortigate_approval_v1"
ARTIFACT_TYPE = "checkpoint_to_fortigate_artifact_v1"
APPROVAL_TTL = 1200


def digest(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def build_draft(plan, options, source_digest, target_digest=None):
    content = {
        **PAIR,
        "pair": PAIR,
        "source_digest": source_digest,
        "target_digest": target_digest,
        "options": options.to_dict(),
        "plan": {
            "source_scope": plan.source_scope,
            "items": [asdict(item) for item in plan.items],
            "decisions": [asdict(item) for item in plan.decisions],
            "findings": [asdict(item) for item in plan.findings],
        },
    }
    content["digest"] = digest(content)
    content["envelope_type"] = DRAFT_TYPE
    return content


def _selected(plan, selected_items):
    if (
        not isinstance(selected_items, list)
        or not selected_items
        or any(not isinstance(key, str) for key in selected_items)
        or len(selected_items) != len(set(selected_items))
    ):
        raise ValueError("Select at least one current Check Point to FortiGate plan item")
    by_key = {item.key: item for item in plan.items}
    state = dispositions(plan)
    pending, chosen = list(selected_items), set()
    while pending:
        key = pending.pop()
        item = by_key.get(key)
        if item is None or state.get(key) not in {"CREATE", "CONFIGURE", "REUSE"}:
            raise ValueError("Check Point to FortiGate approval contains an unknown or blocked item")
        if key in chosen:
            continue
        chosen.add(key)
        pending.extend(item.dependencies)
    if chosen != set(selected_items):
        raise ValueError("Preview and select every dependency before approval")
    return sorted(chosen)


def _draft_is_current(draft):
    if not isinstance(draft, dict) or draft.get("envelope_type") != DRAFT_TYPE:
        return False
    body = {k: v for k, v in draft.items() if k not in {"digest", "envelope_type", "signature"}}
    return draft.get("digest") == digest(body) and all(draft.get(k) == v for k, v in PAIR.items())


def approve_draft(plan, draft, selected_items):
    if not _draft_is_current(draft):
        raise ValueError("Check Point to FortiGate draft changed; prepare the current design again")
    if any(row.blocking for row in plan.findings):
        raise ValueError("Blocking source findings must be resolved before approval")
    selected = _selected(plan, selected_items)
    rendered = FGCLIRenderer().render(plan, approved_items=selected)
    return {
        "envelope_type": APPROVAL_TYPE,
        **PAIR,
        "source_digest": draft["source_digest"],
        "target_digest": draft.get("target_digest"),
        "draft_digest": draft["digest"],
        "selected_items": selected,
        "command_sha256": rendered.command_sha256,
        "command_count": rendered.command_count,
        "expires_at": time.time() + APPROVAL_TTL,
        "approval_id": uuid.uuid4().hex,
    }


def validate_approval(plan, draft, approval):
    if (
        not _draft_is_current(draft)
        or not isinstance(approval, dict)
        or approval.get("envelope_type") != APPROVAL_TYPE
        or any(approval.get(k) != v for k, v in PAIR.items())
        or approval.get("source_digest") != draft.get("source_digest")
        or approval.get("target_digest") != draft.get("target_digest")
        or approval.get("draft_digest") != draft.get("digest")
        or type(approval.get("expires_at")) not in {int, float}
        or not math.isfinite(approval["expires_at"])
        or time.time() >= approval["expires_at"]
    ):
        raise ValueError("A current signed Check Point to FortiGate approval is required")
    selected = _selected(plan, approval.get("selected_items"))
    if selected != approval.get("selected_items"):
        raise ValueError("Check Point to FortiGate approval dependencies changed")
    rendered = FGCLIRenderer().render(plan, approved_items=selected)
    if (
        approval.get("command_sha256") != rendered.command_sha256
        or approval.get("command_count") != rendered.command_count
    ):
        raise ValueError("Approved Check Point to FortiGate commands changed")
    return set(selected)
