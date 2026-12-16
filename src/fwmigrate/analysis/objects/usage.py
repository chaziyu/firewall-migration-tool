"""Reference coverage-aware object usage labels."""


def object_usage(
    object_id: str,
    references: list[dict],
    *,
    coverage_complete: bool,
    object_name: str | None = None,
    scope_id: str | None = None,
) -> dict[str, str | int]:
    matching = [edge for edge in references if edge.get("target_object_id") == object_id]
    possible = [edge for edge in references if edge.get("resolution_status") in {"ambiguous", "unresolved", "source_only"}
                and (object_id in (edge.get("candidate_object_ids") or ())
                     or (object_name and edge.get("configured_name") == object_name
                         and (scope_id is None or edge.get("scope_id") == scope_id)))]
    if any(edge.get("resolution_status") == "resolved" for edge in matching):
        status = "referenced"
    elif matching or possible or not coverage_complete:
        status = "unverified"
    else:
        status = "no_references_found"
    return {
        "object_id": object_id,
        "usage_status": status,
        "direct_reference_occurrences": len(matching),
        "review_note": "No references found does not establish that deletion is safe." if status == "no_references_found" else "",
    }
