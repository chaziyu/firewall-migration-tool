"""Extraction classification for one explicitly measured source unit."""
from dataclasses import dataclass
from enum import Enum


class DiagnosticStatus(str, Enum):
    EXTRACTED = "EXTRACTED"
    EXTRACTED_WITH_EXTRA = "EXTRACTED_WITH_EXTRA"
    PARTIAL = "PARTIAL"
    SOURCE_ONLY = "SOURCE_ONLY"
    UNSUPPORTED = "UNSUPPORTED"
    EMPTY = "EMPTY"
    UNAVAILABLE = "UNAVAILABLE"
    EXCLUDED = "EXCLUDED"


@dataclass(frozen=True)
class ExtractionEvidence:
    observed: bool = False
    proven_empty: bool = False
    mapped: bool = False
    meaningful_gap: bool = False
    retained_extra: bool = False
    retained_source: bool = False
    excluded: bool = False


def classify_extraction(evidence: ExtractionEvidence) -> DiagnosticStatus:
    """Verification and device applicability deliberately do not affect extraction."""
    if evidence.excluded:
        return DiagnosticStatus.EXCLUDED
    if evidence.proven_empty:
        return DiagnosticStatus.EMPTY
    if not evidence.observed:
        return DiagnosticStatus.UNAVAILABLE
    if evidence.mapped:
        if evidence.meaningful_gap:
            return DiagnosticStatus.PARTIAL
        return DiagnosticStatus.EXTRACTED_WITH_EXTRA if evidence.retained_extra else DiagnosticStatus.EXTRACTED
    return DiagnosticStatus.SOURCE_ONLY if evidence.retained_source else DiagnosticStatus.UNSUPPORTED


def aggregate_diagnostics(counts):
    """Keep the atomic distribution with the aggregate; zero rows prove nothing."""
    states = {DiagnosticStatus(key) for key, count in counts.items() if count > 0}
    mapped = {DiagnosticStatus.EXTRACTED, DiagnosticStatus.EXTRACTED_WITH_EXTRA, DiagnosticStatus.PARTIAL}
    gaps = {DiagnosticStatus.SOURCE_ONLY, DiagnosticStatus.UNSUPPORTED}
    if not states:
        return DiagnosticStatus.UNAVAILABLE
    if DiagnosticStatus.PARTIAL in states or (states & mapped and states & gaps):
        return DiagnosticStatus.PARTIAL
    if states <= mapped:
        return (DiagnosticStatus.EXTRACTED_WITH_EXTRA if DiagnosticStatus.EXTRACTED_WITH_EXTRA in states
                else DiagnosticStatus.EXTRACTED)
    if len(states) == 1:
        return next(iter(states))
    # Availability and exclusions are not evidence of empty or complete extraction.
    return DiagnosticStatus.PARTIAL


def section_coverage_rows(sections, source_plane=None):
    """Group native sections by path and scope without inventing typed counts."""
    from collections import Counter

    groups = {}
    for section in sections:
        row = section.model_dump(mode="json") if hasattr(section, "model_dump") else section
        source = row.get("object_count_source")
        typed = row.get("object_count_extracted")
        status = str(getattr(row.get("status"), "value", row.get("status", ""))).upper()
        # Some adapters record a semantic section outcome without counting typed
        # objects. An explicit outcome is evidence; a numeric zero remains zero.
        mapped = typed > 0 if typed is not None else status in {"EXTRACTED", "PARTIAL", "TYPED_WITH_RAW_EXTRA"}
        evidence = ExtractionEvidence(
            observed=source is not None and source > 0,
            proven_empty=row.get("supported_empty") is True and source == 0,
            mapped=mapped,
            meaningful_gap=status == "PARTIAL" or bool(row.get("semantic_unknowns")),
            retained_extra=status == "TYPED_WITH_RAW_EXTRA",
            retained_source=status == "SOURCE_ONLY",
            excluded=status in {"IGNORED", "EXCLUDED"},
        )
        result = classify_extraction(evidence)
        key = (row.get("path") or row.get("domain") or "Source collection", row.get("source_context"))
        group = groups.setdefault(key, {"counts": Counter(), "values": [], "reasons": []})
        group["counts"][result.value] += 1
        group["values"].append((source, typed, row.get("object_count_source_only")))
        for reason in row.get("review_reasons") or row.get("notes") or ():
            if reason not in group["reasons"]:
                group["reasons"].append(reason)
    for (path, context), group in groups.items():
        def total(index):
            values = [value[index] for value in group["values"]]
            return sum(values) if all(value is not None for value in values) else None

        yield {"source_path": path, "status": aggregate_diagnostics(group["counts"]).value,
               "source_records": total(0), "typed_objects": total(1), "source_only_records": total(2),
               "model_gaps": None, "occurrences": sum(group["counts"].values()),
               "measurement_unit": "SECTION", "measurement_basis": "NATIVE_SECTION",
               "status_counts": dict(group["counts"]), "source_context": context,
               "source_plane": source_plane, "verification": "UNVERIFIED",
               "applicability": "UNVERIFIED", "reason": group["reasons"]}


def observed_status_evidence(status):
    """Interpret an adapter's recorded mapping result for an observed occurrence."""
    status = str(getattr(status, "value", status)).upper()
    return {
        "EXTRACTED": ExtractionEvidence(observed=True, mapped=True),
        "TYPED": ExtractionEvidence(observed=True, mapped=True),
        "TYPED_WITH_RAW_EXTRA": ExtractionEvidence(observed=True, mapped=True, retained_extra=True),
        "EXTRACTED_WITH_EXTRA": ExtractionEvidence(observed=True, mapped=True, retained_extra=True),
        "PARTIAL": ExtractionEvidence(observed=True, mapped=True, meaningful_gap=True),
        "SOURCE_ONLY": ExtractionEvidence(observed=True, retained_source=True),
        "UNSUPPORTED": ExtractionEvidence(observed=True),
        "PARSE_ERROR": ExtractionEvidence(observed=True),
        "IGNORED": ExtractionEvidence(excluded=True),
        "EXCLUDED": ExtractionEvidence(excluded=True),
        "EMPTY_SECTION": ExtractionEvidence(proven_empty=True),
    }.get(status, ExtractionEvidence())


def domain_coverage_rows(coverage, domain_statuses):
    """Adapt domain accounting using its atomic record outcomes."""
    from collections import Counter

    for row in coverage:
        counts = Counter(classify_extraction(observed_status_evidence(s)).value
                         for s in domain_statuses.get(row["domain"], ()))
        yield {**row, "source_path": row["domain"], "diagnostic_status": aggregate_diagnostics(counts).value,
               "measurement_unit": "RECORD", "measurement_basis": "NATIVE_OCCURRENCE",
               "status_counts": dict(counts), "verification": "UNVERIFIED"}


def command_coverage_rows(inventory):
    from collections import Counter

    for item in inventory:
        counts = Counter(classify_extraction(observed_status_evidence(command.status)).value
                         for command in item.commands)
        yield {"source_path": item.source_path, "source_context": item.source_context,
               "status": aggregate_diagnostics(counts).value, "occurrences": sum(counts.values()),
               "measurement_unit": "COMMAND", "measurement_basis": "NATIVE_OCCURRENCE",
               "status_counts": dict(counts), "verification": "UNVERIFIED"}


def inventory_diagnostic_rows(rows):
    """Add extraction evidence to already sanitized vendor inventory projections."""
    for row in rows:
        status = row.get("extraction_status", row.get("status"))
        yield {**row, "source_path": row.get("source_path") or row.get("path") or row.get("domain"),
               **({"source_record_id": f"source-order:{row['source_order']}"}
                  if row.get("source_record_id") is None and row.get("source_order") is not None else {}),
               "diagnostic_status": classify_extraction(observed_status_evidence(status)).value,
               "measurement_unit": "RECORD", "verification": "UNVERIFIED"}


def inventory_coverage_rows(rows):
    from collections import defaultdict, Counter

    groups = defaultdict(Counter)
    for row in rows:
        groups[(row.get("source_path"), row.get("source_context"))][row["diagnostic_status"]] += 1
    for (path, context), counts in groups.items():
        yield {"source_path": path, "source_context": context, "status": aggregate_diagnostics(counts).value,
               "occurrences": sum(counts.values()), "measurement_unit": "RECORD",
               "measurement_basis": "NATIVE_OCCURRENCE", "status_counts": dict(counts), "verification": "UNVERIFIED"}
