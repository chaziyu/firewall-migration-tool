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
