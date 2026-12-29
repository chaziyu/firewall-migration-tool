"""Shared report projection for reference evidence in configuration findings."""


def append_reference_findings(sections, references):
    """Attach only explicit origin matches. Unlinked records remain informational evidence."""
    findings = list(sections.get("validation") or ())
    linked = {str(row["reference_id"]): index for index, row in enumerate(findings)
              if isinstance(row, dict) and row.get("reference_id") is not None}
    original_rows = {id(row): index for index, row in enumerate(findings) if isinstance(row, dict)}
    for reference in references:
        row = reference if isinstance(reference, dict) else {"reference": str(reference)}
        origin = row.get("reference_id")
        index = original_rows.get(id(row))
        if index is None and origin is not None:
            index = linked.get(str(origin))
        if index is not None:
            findings[index] = {**findings[index], "reference_evidence": row, "category": "References"}
            continue
        findings.append({
            "severity": "info", "domain": "References", "category": "References",
            "object_name": row.get("source_name") or row.get("owner_name") or row.get("owner"),
            "scope": row.get("scope") or row.get("source_context"),
            "message": row.get("resolution_reason") or row.get("reason") or
                       f"Reference {row.get('reference') or row.get('reference_name') or ''}: "
                       f"{row.get('resolution_status') or row.get('status') or 'unverified'}",
            "reference_evidence": row,
        })
    sections["validation"] = findings
    sections["_diagnostic_references_in_findings"] = True
