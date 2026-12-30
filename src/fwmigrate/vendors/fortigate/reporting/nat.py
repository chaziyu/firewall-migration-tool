"""Shared FortiGate NAT reporting projections."""

from __future__ import annotations

from collections import Counter, defaultdict


def policy_nat_entries(config, derived):
    counts = Counter((item.vdom, item.policy_id) for item in config.firewall.firewall_policies)
    grouped = defaultdict(list)
    for item in derived.nat:
        grouped[(item.vdom, item.policy_id)].append(item)
    return counts, grouped


def policy_nat_review(key, counts, entries):
    if key[1] is None or counts[key] != 1:
        return ["Ambiguous policy identity; NAT entries were not joined."]
    reasons = [reason for item in entries for reason in item.issues]
    if len(entries) > 1:
        reasons.append("Multiple NAT modes: " + ", ".join(item.translation_type for item in entries))
    return reasons
