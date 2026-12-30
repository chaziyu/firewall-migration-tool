"""Shared FortiGate firewall policy reporting projections."""

from __future__ import annotations

from collections import defaultdict

from ..transform.policies import policy_semantics


def policy_positions(policies):
    """Actual configured sequence within each VDOM, independent of policy ID."""
    positions = defaultdict(int)
    for policy in policies:
        scope = policy.vdom or "root"
        positions[scope] += 1
        yield policy, positions[scope]


def policy_decision(policy, effective_values=()):
    semantic = policy_semantics(policy, effective_values)
    return {
        "effective_action": semantic.action.effective_value,
        # Keep the established display label while exposing evidence certainty separately.
        "action_origin": "FortiOS default" if semantic.action.origin == "Not established" else semantic.action.origin,
        "action_evidence_status": semantic.action.status,
        "effective_status": semantic.status.effective_value,
        "status_origin": "FortiOS default" if semantic.status.origin == "Not established" else semantic.status.origin,
        "status_evidence_status": semantic.status.status,
        "semantic_state": semantic.state,
        "address_family": semantic.address_family,
    }
