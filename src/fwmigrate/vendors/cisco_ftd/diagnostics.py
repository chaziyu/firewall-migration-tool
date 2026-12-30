"""Diagnostic projections for an archived FMC source. Native observations stay separate."""
from collections import Counter, defaultdict

from fwmigrate.extraction.diagnostics import (
    ExtractionEvidence, aggregate_diagnostics, classify_extraction,
)
from fwmigrate.sanitization.secret_redaction import sanitize_raw_text, sanitize_source_attributes
from .snapshot_reporting import snapshot_object_count, snapshot_object_rows


def _status(evidence):
    return classify_extraction(evidence).value


def _safe_evidence(value):
    def scrub(item):
        if isinstance(item, str):
            return sanitize_raw_text(item)
        if isinstance(item, dict):
            return {key: scrub(child) for key, child in item.items()}
        if isinstance(item, (tuple, list)):
            return [scrub(child) for child in item]
        return item

    return scrub(sanitize_source_attributes(value))


def _field_evidence(status):
    # The field observer records mapping outcomes at the point of projection.
    # A pending verification alone cannot establish an extraction outcome.
    return {
        "Extracted": ExtractionEvidence(observed=True, mapped=True),
        "Partial": ExtractionEvidence(observed=True, mapped=True, meaningful_gap=True),
        "Not configured": ExtractionEvidence(proven_empty=True),
        "Excluded": ExtractionEvidence(excluded=True),
        "Unsupported": ExtractionEvidence(observed=True),
    }.get(status, ExtractionEvidence())


def _bucket_verification(outcomes):
    if outcomes == {"Extracted"}:
        return "Direct mapping"
    if outcomes == {"Validation only"}:
        return "Eligibility check"
    if outcomes == {"Excluded"}:
        return "N/A"
    return "Unverified"


def _bucket_reason(status, outcomes):
    if status == "EXCLUDED":
        return "Excluded metadata or sensitive field."
    if status == "EMPTY":
        return "Explicitly observed empty or not configured value."
    if outcomes == {"Validation only"}:
        return "Validation only; eligibility check, not extraction."
    if "Validation only" in outcomes:
        return "Includes validation-only eligibility checks and absent or unavailable values; deployment applicability is unverified."
    if status == "UNAVAILABLE":
        return "Absent, null, or unverified source value; deployment applicability is unverified."
    if status == "UNSUPPORTED":
        return "Observed field without a supported mapping."
    if status == "PARTIAL":
        return "Partial mapping; deployment applicability is unverified."
    return "Field assessment recorded; deployment applicability is unverified."


def fmc_coverage_rows(config):
    """One row per field and atomic status bucket so mixed paths never overwrite leaf counts."""
    grouped = defaultdict(Counter)
    for row in config.source_metadata.get("field_accounting", ()):
        grouped[(row["name"], row.get("source_plane"), row.get("target"))][row["status"]] += row["count"]
    for (path, plane, target), outcomes in sorted(
        grouped.items(), key=lambda entry: (entry[0][0], entry[0][1] or "", entry[0][2] or "")
    ):
        buckets = defaultdict(Counter)
        path_counts = Counter()
        for outcome, count in outcomes.items():
            atomic = _status(_field_evidence(outcome))
            buckets[atomic][outcome] += count
            path_counts[atomic] += count
        rollup = aggregate_diagnostics(path_counts).value
        for status in sorted(buckets):
            bucket_outcomes = buckets[status]
            count = sum(bucket_outcomes.values())
            yield {
                "source_path": path,
                "status": status,
                "path_rollup_status": rollup,
                "occurrences": count,
                "measurement_unit": "FIELD",
                "measurement_basis": "NATIVE_FIELD_ASSESSMENT",
                "status_counts": {status: count},
                "source_statuses": dict(sorted(bucket_outcomes.items())),
                "typed_objects": None,
                "source_records": None,
                "source_only_records": None,
                "model_gaps": None,
                "source_plane": plane,
                "target": target,
                "verification": _bucket_verification(set(bucket_outcomes)),
                "applicability": "UNVERIFIED",
                "completeness": "PARTIAL",
                "reason": _bucket_reason(status, set(bucket_outcomes)),
            }


def _inventory_extras(config):
    meta = config.source_metadata
    evidence = config.archived_device_evidence
    if evidence:
        for row in evidence.ha_records:
            yield "HA evidence", row.model_dump(mode="python", exclude_unset=True)
    for row in meta.get("lina_acl_rows", ()):
        yield "ACL statement", row
    for row in meta.get("lina_acl_unidentified", ()):
        yield "ACL statement", row
    for row in meta.get("lina_vpn_evidence", ()):
        yield "VPN statement", row
    for row in meta.get("lina_interface_reconciliation", ()):
        yield "Interface relationship", row


def _snapshot_record_id(row, index):
    plane = row.get("source_plane") or "fmc-backup-vms"
    scope = row.get("scope") or "unscoped"
    if row.get("record_kind") == "Link":
        parent = row.get("parent_id") or "unknown-parent"
        target = row.get("target_id") or "unknown-target"
        pos = row.get("position")
        return f"{plane}/{scope}/link/{parent}->{target}/pos={pos if pos is not None else index}"
    uid = row.get("source_id")
    kind = row.get("type") or "object"
    return f"{plane}/{scope}/object/{kind}/{f'id={uid}' if uid else f'index={index}'}"


def _extra_record_id(kind, row, index):
    plane = row.get("source_plane") or "fmc-backup"
    ctx = row.get("source_context") or "unscoped"
    slug = kind.lower().replace(" ", "-")
    locator = (
        f"id={row['source_id']}" if row.get("source_id") is not None
        else f"line={row['line']}" if row.get("line") is not None
        else f"line={row['source_line_number']}" if row.get("source_line_number") is not None
        else f"index={index}"
    )
    return f"{plane}/{ctx}/{slug}/{locator}"


def fmc_inventory_count(config, inventory):
    return len(inventory) + snapshot_object_count(config) + sum(1 for _ in _inventory_extras(config))


def fmc_inventory_rows(config, inventory, derived=None):
    """List source observations, including links as links. Keep device scope unverified."""
    for item in inventory:
        native = item.source_path.endswith("/native-resources")
        # Backup inventory marks every typed record PARTIAL for manual review.
        # Device applicability is independent of the typed object mapping.
        status = "SOURCE_ONLY" if native else ("EXTRACTED" if item.status.value == "PARTIAL" else item.status.value)
        yield {
            "source_path": item.source_path, "name": item.name, "extraction_status": status,
            "source_record_id": item.source_record_id, "source_id": item.source_id,
            "source_type": item.source_type, "source_context": item.source_context,
            "source_plane": item.source_attributes.get("source_plane", config.source_plane),
            "measurement_unit": "OBJECT", "verification": "UNVERIFIED",
            "applicability": "UNVERIFIED", "source_attributes": _safe_evidence(item.source_attributes),
        }
    for index, row in enumerate(snapshot_object_rows(config, getattr(derived, "snapshot_group_graph", None)) or (), 1):
        link = row["record_kind"] == "Link"
        yield {
            "source_path": "fmc-backup-vms/object-links" if link else "fmc-backup-vms/object-definitions",
            "name": row.get("name"), "extraction_status": "SOURCE_ONLY",
            "source_record_id": _snapshot_record_id(row, index), "source_id": row.get("source_id"),
            "source_type": "Relationship" if link else "Definition", "source_plane": row.get("source_plane"),
            "source_context": row.get("scope"), "measurement_unit": "RELATIONSHIP" if link else "OBJECT",
            "verification": "UNVERIFIED", "applicability": "UNVERIFIED", "source_attributes": _safe_evidence(row),
        }
    for index, (kind, row) in enumerate(_inventory_extras(config), 1):
        yield {
            "source_path": f"fmc-backup/{kind.lower().replace(' ', '-')}", "name": row.get("name"),
            "source_record_id": _extra_record_id(kind, row, index), "source_type": kind,
            "source_plane": row.get("source_plane", "fmc-backup"), "source_context": row.get("source_context"),
            "extraction_status": "SOURCE_ONLY", "measurement_unit": "RELATIONSHIP" if "relationship" in kind.lower() else "RECORD",
            "verification": "UNVERIFIED", "applicability": "UNVERIFIED", "source_attributes": _safe_evidence(row),
        }
