"""Shared FortiGate firewall policy reporting projections."""

from __future__ import annotations

from collections import defaultdict


def policy_positions(policies):
    """Actual configured sequence within each VDOM, independent of policy ID."""
    positions = defaultdict(int)
    for policy in policies:
        scope = policy.vdom or "root"
        positions[scope] += 1
        yield policy, positions[scope]


def policy_decision(policy, derived):
    semantic = derived.policy_view(policy)
    return {
        "effective_action": semantic.action.effective_value or semantic.action.source_value or "deny",
        # Keep the established display label while exposing evidence certainty separately.
        "action_origin": "FortiOS default" if semantic.action.origin == "Not established" else semantic.action.origin,
        "action_evidence_status": semantic.action.status,
        "effective_status": semantic.status.effective_value or semantic.status.source_value or "enable",
        "status_origin": "FortiOS default" if semantic.status.origin == "Not established" else semantic.status.origin,
        "status_evidence_status": semantic.status.status,
        "semantic_state": semantic.state,
        "address_family": semantic.address_family,
    }
