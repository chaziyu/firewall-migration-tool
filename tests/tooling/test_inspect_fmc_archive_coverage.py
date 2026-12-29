from collections import Counter, defaultdict

from scripts.diagnostics.inspect_fmc_archive_coverage import add_revision


def test_aggregate_coverage_counts_partial_records_without_source_values():
    summary = {
        "revisions": 0, "source_records": 0, "outside_allowlist": 0, "invalid_candidates": 0,
        "records_by_type": defaultdict(Counter), "fields_by_outcome": defaultdict(Counter),
    }
    metadata = {
        "record_accounting": {"NetworkObject": {
            "discovered": 2, "mapped": 1, "rejected": 1, "unsupported": 0}},
        "field_accounting": [{"name": "NetworkObject.ip", "status": "Partial", "count": 1}],
        "application_catalog_evidence": {"counts": {"reference_MATCHED": 2}},
        "auxiliary_accounting": {"device_info": {"rows": 1, "partial": 1}},
        "auxiliary_device_field_counts": {"model": 1},
        "auxiliary_device_evidence": [{"identity_candidates": [{"field": "uid", "status": "NOT_OBSERVED"}]}],
    }
    deployment = {"objects": {"rows": 3, "candidate_rows": 2, "invalid_candidate_rows": 0}}
    add_revision(summary, metadata, deployment)
    add_revision(summary, metadata, deployment)
    assert summary["revisions"] == 2 and summary["source_records"] == 6
    assert summary["outside_allowlist"] == 2
    assert summary["records_by_type"]["NetworkObject"]["mapped"] == 2
    assert summary["fields_by_outcome"]["NetworkObject.ip"]["Partial"] == 2
    assert summary["application_catalog"]["reference_MATCHED"] == 4
    assert summary["auxiliary_records"]["device_info"]["partial"] == 2
    assert summary["device_info_fields"]["model"] == 2
    assert summary["device_identity_candidates"]["uid.NOT_OBSERVED"] == 2
