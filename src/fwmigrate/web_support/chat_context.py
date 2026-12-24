"""Small session-local chat context helpers; no inferred facts or extra AI calls."""

from __future__ import annotations

import re

MAX_WORKING_CHARS = 6000
MAX_WORKING_TURNS = 8


def retain_user_context(previous: list[str], question: str) -> list[str]:
    """Keep bounded user statements verbatim; do not extract model-generated facts."""
    from fwmigrate.sanitization.secret_redaction import sanitize_raw_text

    value = sanitize_raw_text(question.strip())[:3000]
    if not value:
        return previous
    turns = [item for item in previous if item != value] + [value]
    while len(turns) > MAX_WORKING_TURNS or sum(map(len, turns)) > MAX_WORKING_CHARS:
        turns.pop(0)
    return turns


def earlier_user_context(working: list[str], recent: list[dict[str, str]]) -> str:
    """Only send statements not already present in the recent history."""
    present = {row["content"] for row in recent if row.get("role") == "user"}
    earlier = [text for text in working if text not in present]
    return "\n".join("- " + text for text in earlier)


def requested_policy_ids(question: str) -> set[str]:
    """Resolve explicit policy identifiers, including 'policies 3 and 22'."""
    groups = re.findall(r"\b(?:polic(?:y|ies)|rule[s]?)\s*(?:ids?\s*[:=]?\s*)?(#?\d+(?:\s*(?:,|and|&|/)\s*#?\d+)*)", question, re.I)
    return {number for group in groups for number in re.findall(r"\d+", group)}


def is_detailed(question: str) -> bool:
    return bool(re.search(r"\b(detailed|comprehensive|in depth|step by step|exhaustive)\b", question, re.I))


# Prefer source evidence for ambiguous questions; only bypass it for clearly
# self-contained hypotheticals or introductory definitions.
_SOURCE_REFERENCE = re.compile(
    r"\b(?:uploaded|loaded|actual|current|our|my|this|existing|provided)\s+(?:\w+\s+){0,3}"
    r"(?:config(?:uration)?|firewall|polic(?:y|ies)|vip[s]?|network|topology|report|device|rule[s]?|tunnel[s]?)\b"
    r"|\b(?:from|in|against|based on)\s+(?:the\s+)?(?:uploaded\s+|actual\s+|provided\s+)?(?:config(?:uration)?|report)\b"
    r"|\b(?:both|these|those|above|previous)\s+(?:vip[s]?|polic(?:y|ies)|rule[s]?|tunnel[s]?)\b",
    re.I,
)
_SCENARIO_DEVICE = re.compile(r"\b(?:router|firewall|switch|host|device|server|gateway)\s+[A-Z]\b", re.I)
_DEFINITION = re.compile(r"^(?:what (?:is|are|does)|define|explain(?: the concept of)?|how does)\s+"
                         r"(?:an?\s+|the\s+)?(?:DNAT|SNAT|NAT(?:-T)?|IPsec|IKE(?:v[12])?|ARP|NDP|LACP|"
                         r"VLAN|SD-?WAN|BGP|OSPF|TCP|UDP|ESP|a virtual IP|VIP|a routing next hop|"
                         r"stateful inspection|reverse DNAT|asymmetric routing)(?:\s+(?:mean|work|operate|in networking))?[?.!]*$", re.I)


def context_route(question: str) -> str:
    """Conservative report-mode intent routing, independent of output budget."""
    question = question.strip()
    if _SOURCE_REFERENCE.search(question) or requested_policy_ids(question):
        return "comprehensive" if is_detailed(question) else "focused"
    devices = {match.group(0).lower() for match in _SCENARIO_DEVICE.finditer(question)}
    hypothetical = len(devices) >= 2 and bool(re.search(
        r"\b(?:assuming|assume|suppose|imagine|hypothetical|scenario|ordinary|standard)\b", question, re.I))
    if hypothetical or _DEFINITION.fullmatch(question) or re.match(
        r"^(?:in general|generally speaking|hypothetically|as a general networking question)\b", question, re.I
    ):
        return "general"
    return "comprehensive" if is_detailed(question) else "focused"


def report_history(history: list[dict[str, str]]) -> list[dict[str, str]]:
    """Do not feed independent general scenarios back into real investigations."""
    return [item for item in history if item.get("context_route") != "general"]


def report_context_budget(question: str, route: str, configured: int, has_prior_context: bool) -> int:
    if route == "general":
        return 0
    if route == "comprehensive":
        return min(50000, configured * 2)
    # Narrow lookup only when no ongoing troubleshooting context is needed.
    if not has_prior_context and re.fullmatch(
        r"(?:list|show|explain|describe|display)\s+(?:the\s+)?(?:configured\s+)?"
        r"(?:polic(?:y|ies)\s*#?\d+(?:\s*(?:,|and)\s*#?\d+)*|vip[s]?|route[s]?|interface[s]?)"
        r"[?.!]*", question.strip(), re.I,
    ):
        return min(configured, 8000)
    return min(configured, 20000)
