import gzip
from io import BytesIO
import tarfile
from uuid import UUID

from fwmigrate.collection.cisco_ftd.fmc.backup.manager_settings import _FIELDS, _project, read_manager_settings


def test_manager_settings_are_allowlisted_and_keep_native_codes(tmp_path):
    uid = str(UUID(int=1))
    realm = dict.fromkeys(_FIELDS["realm_info"])
    realm.update(realm_id="42", name="Example Realm", domain_uuid="not-a-uuid", type="AD",
                 timeout_user_sessions_seconds="3600", deleted_time="0", password="secret")
    columns = list(realm)
    sql = ("CREATE TABLE realm_info (\n" +
           ",\n".join(f"  `{key}` text" for key in columns) + "\n);\n" +
           "INSERT INTO realm_info VALUES (" +
           ",".join("NULL" if realm[key] is None else "'" + realm[key] + "'" for key in columns) + ");\n")
    path = tmp_path / "backup.tar"
    data = gzip.compress(sql.encode())
    with tarfile.open(path, "w") as archive:
        entry = tarfile.TarInfo("var/tmp/test/db.realm_info.dump.gz")
        entry.size = len(data)
        archive.addfile(entry, BytesIO(data))
    result = read_manager_settings(path)
    record, = result["tables"]["realm_info"]["records"]
    assert record["realm_id"] == 42
    assert record["timeout_user_sessions_seconds"] == 3600
    assert "domain_uuid" not in record
    assert "secret" not in str(result)
    assert result["tables"]["realm_info"]["unprojected_fields"] == {"domain_uuid": 1}
    assert result["tables"]["netmap_info"]["status"] == "UNAVAILABLE_OR_NO_PARSED_ROWS"
    assert _project("classification_new", {"uuid": uid, "priority": "3", "class": "Example",
                                           "name": "Example", "read_only": "1", "ord": "9"}) == {
        "uuid": uid, "class": "Example", "name": "Example", "priority": 3, "read_only": 1, "ord": 9}


def test_manager_projection_rejects_unbounded_or_sensitive_values():
    assert _project("realm_info", {"realm_id": "9" * 30, "name": "user:password@example",
                                   "timeout_user_sessions_seconds": "-1; SELECT 1"}) == {}


def test_manager_reader_accepts_missing_optional_columns(tmp_path):
    sql = ("CREATE TABLE realm_info (\n  `realm_id` int,\n  `name` text,\n"
           "  `timeout_user_sessions_seconds` int\n);\n"
           "INSERT INTO realm_info VALUES (1,'Example',60);\n")
    path = tmp_path / "backup.tar"
    data = gzip.compress(sql.encode())
    with tarfile.open(path, "w") as archive:
        entry = tarfile.TarInfo("var/tmp/test/db.realm_info.dump.gz")
        entry.size = len(data)
        archive.addfile(entry, BytesIO(data))
    record, = read_manager_settings(path)["tables"]["realm_info"]["records"]
    assert record == {"realm_id": 1, "name": "Example", "timeout_user_sessions_seconds": 60}
