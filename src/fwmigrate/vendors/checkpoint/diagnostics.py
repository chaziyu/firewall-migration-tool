"""Project Check Point source observations without assuming collection completeness."""
from collections import Counter, defaultdict

from fwmigrate.extraction.diagnostics import aggregate_diagnostics, classify_extraction, observed_status_evidence
from .extraction.source_inventory import inventory_extraction_status


def checkpoint_coverage_rows(inventory):
    groups = defaultdict(Counter)
    for item in inventory:
        status = classify_extraction(observed_status_evidence(inventory_extraction_status(item))).value
        groups[(item.command or item.object_type or "Source inventory", item.source_plane, item.domain_uid)][status] += 1
    for (path, plane, domain), counts in groups.items():
        yield {"source_path": path, "source_plane": plane, "scope": domain,
               "status": aggregate_diagnostics(counts).value, "occurrences": sum(counts.values()),
               "measurement_unit": "RECORD", "measurement_basis": "NATIVE_OCCURRENCE",
               "status_counts": dict(counts), "verification": "UNVERIFIED"}


def checkpoint_inventory_rows(inventory):
    from .web_report.shared import _project

    for item in inventory:
        yield {**_project(item), "source_path": item.command or item.object_type or "Source inventory",
               "extraction_status": inventory_extraction_status(item) or "UNAVAILABLE",
               "measurement_unit": "RECORD", "verification": "UNVERIFIED"}
