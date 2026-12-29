from scripts.diagnostics.inspect_fmc_backup import relationship_map_summary
from scripts.diagnostics.inspect_fmc_relationships import add_revision
from collections import Counter


def test_relationship_summary_excludes_source_identifiers():
    result = relationship_map_summary({
        "DOMAIN_HIERARCHY": {"status": "ARCHIVED_CANDIDATE", "records": [
            {"domain_uuid": "source-value", "status": "UUID_ID_CANDIDATE"}]},
        "DEVICE_POLICY_MAP": {"manager_crosswalk": {"status": "MANAGER_PAIR_CANDIDATE", "records": [
            {"device_uuid": "device-value", "policy_uuid": "policy-value"}]}},
    })
    assert result["DOMAIN_HIERARCHY"]["record_status_counts"] == {"UUID_ID_CANDIDATE": 1}
    assert result["DEVICE_POLICY_MAP"]["manager_crosswalk"]["record_count"] == 1
    assert "value" not in repr(result)


def test_archive_relationship_counts_keep_pair_and_sensor_evidence_separate():
    summary = Counter()
    add_revision(summary, {
        "revision_link_evidence": {"maps": {"DEVICE_POLICY_MAP": {"manager_crosswalk": {
            "status": "MANAGER_PAIR_CANDIDATE", "records": [
                {"manager_tables": ["active_device_policies"], "device_observed_in_revision": True},
                {"manager_tables": [], "policy_observed_in_revision": True},
            ]}}}},
    })
    assert summary["manager_pair_rows"] == summary["sensor_only_rows"] == 1
    assert summary["manager_pair.active_device_policies"] == 1
    assert summary["device.observed"] == summary["policy.observed"] == 1
