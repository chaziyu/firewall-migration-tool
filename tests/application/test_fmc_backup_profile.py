from fwmigrate.application.source.cisco_ftd.fmc.backup.profile import _archived_ha_membership


def test_archived_ha_membership_requires_unambiguous_explicit_evidence():
    record = {"primary_uuid": "a", "secondary_uuids": ["b"]}
    evidence = {"device_uuid_candidate": "b", "identity_status": "CANDIDATE", "ha_records": [record]}
    assert _archived_ha_membership(evidence) == record
    assert _archived_ha_membership({**evidence, "identity_status": "CANDIDATE_WITH_INTERFACE_CONFLICT"}) is None
    assert _archived_ha_membership({**evidence, "ha_records": [record, record]}) is None
    assert _archived_ha_membership({**evidence, "ha_records": [{**record, "secondary_uuids": None}]}) is None
    assert _archived_ha_membership({**evidence, "ha_records": [{**record, "secondary_uuids": ["b", "b"]}]}) is None



def test_metadata_profile_preserves_source_counts_and_identity_without_full_mapping(tmp_path):
    import json
    import sqlite3

    from fwmigrate.application.source.cisco_ftd.fmc.backup.profile import _profile_database
    from fwmigrate.collection.cisco_ftd.fmc.backup.archive import BackupLimits
    from fwmigrate.collection.cisco_ftd.fmc.backup.deployment import deployment_records, open_database
    from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment

    path = tmp_path / "deployment.db"
    device = "11111111-1111-4111-8111-111111111111"
    uid = "22222222-2222-4222-8222-222222222222"
    with sqlite3.connect(path) as connection:
        for table in ("objects", "policies"):
            connection.execute(f"CREATE TABLE {table}(uuid TEXT, name TEXT, type TEXT, data TEXT)")
        connection.executemany("INSERT INTO objects VALUES (?, ?, ?, ?)", [
            (uid, "sample", "NetworkObject", json.dumps({"uuid": uid, "name": "sample", "isGroup": "false"})),
            (uid, "sample", "networkobject", "{}"),
            (uid, "sample", "UnknownType", "{}"),
        ])
        connection.execute("INSERT INTO policies VALUES (?, ?, ?, ?)", (
            uid, "sample", "NGFWPolicy", json.dumps({"uuid": uid, "name": "sample", "deviceUuid": device}),
        ))
    accounting = {}
    with open_database(path) as connection:
        config = map_deployment(deployment_records(connection, accounting=accounting), "1", "2")
    profile = _profile_database(path, ("1", "2"), BackupLimits())
    assert profile["profile_scope"] == "METADATA_ONLY"
    assert profile["source_objects"] == accounting["objects"]["type_counts"]["NetworkObject"] == 1
    assert profile["device_uuid_candidate"] == config.source_metadata["archived_device_evidence"]["device_uuid_candidate"]
    assert "mapped_objects" not in profile
