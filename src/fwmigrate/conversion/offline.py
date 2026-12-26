"""Shared offline draft digesting, planning_scope, and selection validation helpers."""

from __future__ import annotations

from typing import Any

from .artifact import canonical_digest

VALID_PLANNING_SCOPES = frozenset({"full", "addresses", "services", "objects"})
READY_DISPOSITIONS = frozenset({"CREATE", "CONFIGURE"})


def validate_planning_scope(planning_scope: str) -> str:
    """Validate that planning_scope is one of the supported offline scopes."""
    if not isinstance(planning_scope, str) or planning_scope not in VALID_PLANNING_SCOPES:
        allowed = ", ".join(sorted(VALID_PLANNING_SCOPES))
        raise ValueError(f"Unsupported planning_scope '{planning_scope}'; expected one of: {allowed}")
    return planning_scope


def verify_draft_identity(
    draft: dict[str, Any],
    *,
    pair: dict[str, str],
    source_digest: str,
    draft_digest: str | None,
    envelope_type: str | None = None,
) -> dict[str, dict[str, Any]]:
    """Verify draft envelope type, pair metadata, source_digest, and canonical digest."""
    expected_envelope = envelope_type or (pair["pair_id"] + "_draft_v2")
    body = {k: v for k, v in draft.items() if k != "digest"}
    if (
        draft.get("envelope_type") != expected_envelope
        or any(draft.get(k) != v for k, v in pair.items())
        or draft.get("source_digest") != source_digest
        or draft.get("digest") != canonical_digest(body)
        or draft_digest != draft.get("digest")
    ):
        raise ValueError("Source or draft changed; prepare the current design again")
    rows_list = draft.get("configuration") or []
    rows = {row["key"]: row for row in rows_list}
    if len(rows) != len(rows_list):
        raise ValueError("Duplicate configuration item identity in draft")
    return rows


def validate_selection_keys(
    rows: dict[str, dict[str, Any]],
    selected_groups: Any,
    *,
    allow_empty: bool = False,
    ready_dispositions: frozenset[str] = READY_DISPOSITIONS,
    blockers_key: str = "blockers",
    check_semantic_dependencies: bool = False,
) -> set[str]:
    """Validate selection uniqueness, readiness, and dependency closure against draft rows."""
    if not isinstance(selected_groups, list):
        raise ValueError("selected_groups must be a list of configuration item keys")
    if not selected_groups and not allow_empty:
        raise ValueError("Select at least one ready configuration item")
    if any(not isinstance(key, str) for key in selected_groups):
        raise ValueError("selected_groups entries must be strings")
    if len(set(selected_groups)) != len(selected_groups):
        raise ValueError("selected_groups must contain unique keys")

    selected = set(selected_groups)
    for key in selected:
        if key not in rows:
            raise ValueError(f"Unknown configuration item '{key}'")
        row = rows[key]
        if row.get("render_disposition") not in ready_dispositions or row.get(blockers_key):
            raise ValueError(f"Configuration item '{key}' is blocked and cannot be generated")
        if key in row.get("dependencies", ()):
            raise ValueError(f"Configuration item '{key}' has a self-dependency")
        missing_deps = [dep for dep in row.get("dependencies", ()) if dep not in selected]
        if missing_deps:
            raise ValueError(
                f"Configuration item '{key}' requires missing selected dependencies: {', '.join(missing_deps)}"
            )
        if check_semantic_dependencies:
            missing_sem_deps = [
                dep for dep in row.get("semantic_dependencies", ())
                if dep in rows and rows[dep].get("render_disposition") in ready_dispositions and dep not in selected
            ]
            if missing_sem_deps:
                raise ValueError(
                    f"Configuration item '{key}' requires missing semantic dependencies: {', '.join(missing_sem_deps)}"
                )
    return selected


__all__ = [
    "READY_DISPOSITIONS",
    "VALID_PLANNING_SCOPES",
    "canonical_digest",
    "validate_planning_scope",
    "validate_selection_keys",
    "verify_draft_identity",
]
