from fwmigrate.application.source.fmc_backup_profile import _archived_ha_membership


def test_archived_ha_membership_requires_unambiguous_explicit_evidence():
    record = {"primary_uuid": "a", "secondary_uuids": ["b"]}
    evidence = {"device_uuid_candidate": "b", "identity_status": "CANDIDATE", "ha_records": [record]}
    assert _archived_ha_membership(evidence) == record
    assert _archived_ha_membership({**evidence, "identity_status": "CANDIDATE_WITH_INTERFACE_CONFLICT"}) is None
    assert _archived_ha_membership({**evidence, "ha_records": [record, record]}) is None
    assert _archived_ha_membership({**evidence, "ha_records": [{**record, "secondary_uuids": None}]}) is None
    assert _archived_ha_membership({**evidence, "ha_records": [{**record, "secondary_uuids": ["b", "b"]}]}) is None
