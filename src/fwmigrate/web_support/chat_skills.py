"""Small built-in task instructions; never loaded from configuration files."""

from __future__ import annotations

import re

_SKILLS = (
    (r"\b(?:nat|dnat|snat|vips?|public|expos\w*|port.forward\w*|management)\b",
     "NAT/exposure: trace the translated destination first. If a downstream device owns it, ordinary delivery "
     "terminates at that device unless another translation or proxy is evidenced. A route to a connected subnet "
     "does not prove IP ownership. A firewall interface's management access settings describe that firewall only. "
     "Separate VIP mapping, policy match, downstream service listening and observed reachability."),
    (r"\b(?:route[s]?|routing|next hop|packet|traffic|flow|topology|interfaces?)\b",
     "Traffic: distinguish local delivery from transit, next hop from destination, and configured routes from "
     "live forwarding. Do not invent interface masks, gateway ownership or return routes. Stateful reverse NAT "
     "is separate from policy source NAT. Simulator inputs and scope must be explicit."),
    (r"\b(?:vpn|ipsec|ike|tunnel[s]?|phase\s*[12]|nat.t)\b",
     "VPN: distinguish the outer IKE/IPsec endpoints from inner traffic selectors. A VIP may carry UDP 500/4500 "
     "or ESP to a downstream termination device. Private selectors alone never prove VIP independence. "
     "Check endpoint ownership and public mappings; configuration cannot establish live tunnel health."),
    (r"\b(?:policy|policies|rules?|services?|objects?|reference[s]?)\b",
     "Policy: preserve scope, rule order and exact service/source restrictions. A reference or ALL service "
     "does not prove a live match or an open listening port. Missing fields or omitted rows are unknown."),
    (r"\b(?:security|risk|expos\w*|remediat\w*|chang\w*|harden\w*|production|investigat\w*)\b",
     "Security/change: separate observed facts, conditional findings and unknowns. Identical SSH host keys "
     "support a common endpoint/key, not physical identity proof. Before a production change identify required "
     "services, endpoints, dependencies, staged verification and rollback; do not prescribe management ports "
     "without evidence or guarantee no disruption."),
    (r"\b(?:migrat\w*|convert|compatib\w*)\b",
     "Migration: identify unsupported or unverified features separately from source defects. Do not invent "
     "target syntax, equivalence, default settings or target reachability."),
)


def task_guidance(question: str) -> str:
    selected = [guide for pattern, guide in _SKILLS if re.search(pattern, question, re.I)]
    return "\n".join(selected)


def consistency_warnings(answer: str, focus: str, summary: str = "") -> list[str]:
    """Narrow heuristics, not a proof of correctness; surface explicit overclaims."""
    warnings = []
    if re.search(r"\b(?:vpn|ipsec|ike|tunnel[s]?)\b", focus + " " + answer, re.I):
        if re.search(r"\b(?:zero|no|none)\s+(?:impact|disruption|effect)\b|\b(?:will not|cannot|won't)\s+(?:affect|impact)\b|"
                     r"\b(?:completely|entirely|guaranteed)\s+(?:isolated|independent)\b|\bVPN stability\s*\(none\)", answer, re.I):
            warnings.append("VPN independence is not established by private selectors; verify outer endpoints and VIP dependencies before changes.")
    if re.search(r"\b(?:ssh|host.key|fingerprint)\b", focus + " " + answer, re.I):
        if re.search(r"\b(?:definitive|absolute|mathematical|conclusive)\s+proof\b|\bproves?\s+(?:the|that the)\s+(?:same|physical)\b", answer, re.I):
            warnings.append("Matching SSH host keys are evidence of a common key or endpoint, not definitive physical identity.")
    if "Mapped destination ownership check" in summary:
        # A deterministic conditional boundary, not an inference from an object's name.
        warnings.append("If the user-reported destination owner actually owns that address, normal Layer 3 delivery is local to that device. A downstream route alone cannot deliver that packet to another device.")
    if re.search(r"\ballowaccess\b", answer, re.I) and re.search(r"\b(?:downstream|switch|router)\b", answer, re.I):
        warnings.append("Administrative access settings of the source firewall do not establish the downstream device's listening services or ACLs.")
    if re.search(r"\b(?:vpn[s]?|tunnels?)\s+(?:are|is)\s+(?:active|up|healthy|operational)\b", answer, re.I):
        warnings.append("An offline configuration cannot establish current operational tunnel status.")
    if re.search(r"\b(?:remediat\w*|chang\w*|harden\w*|production)\b", focus, re.I) and re.search(r"\b(?:vip[s]?|nat|policy|vpn)\b", answer, re.I):
        if not re.search(r"\b(?:verify|confirm|dependency|dependencies|rollback|maintenance window)\b", answer, re.I):
            warnings.append("Before production changes, verify service and VPN dependencies, stage changes and prepare rollback.")
    return warnings
