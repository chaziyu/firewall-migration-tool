from io import BytesIO
import sqlite3
from types import SimpleNamespace
from uuid import UUID

from openpyxl import load_workbook

from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.collection.cisco_ftd.fmc.backup.deployment import auxiliary_records
from fwmigrate.vendors.cisco_ftd.export.excel import export_ftd_excel
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import add_auxiliary_settings, map_deployment
from fwmigrate.vendors.cisco_ftd.fmc.backup.metadata import interface_attribute_evidence


def uid(number):
    return str(UUID(int=number))


def test_interface_and_intrusion_owner_evidence_remain_scoped():
    config = map_deployment([
        ("objects", uid(1), "NGFWInterface", {"name": "inside", "attributes": {
            "domain": {"uuid": uid(2), "literal": "Global"}, "lastModifiedTime": 123}}),
        ("objects", uid(3), "IntrusionLayer", {"name": "Layer", "owner": uid(4)}),
        ("policies", uid(4), "IntrusionPolicy", {"name": "Policy"}),
    ], "1", "2")
    iface = config.device_interfaces[0]
    assert iface.source_attributes["native_interface_attributes"] == {
        "domain_uuid": uid(2), "domain_literal": "Global", "last_modified_time_native": 123}
    assert iface.domain_id == uid(2)
    layer = next(item for item in config.native_resources if item.source_id == uid(3))
    assert layer.raw_extra["native_owner_uuid"] == uid(4)
    assert layer.raw_extra["native_owner_match"]["status"] == "ID_CANDIDATE"
    statuses = {row["name"]: row["status"] for row in config.source_metadata["field_accounting"]}
    assert statuses["NGFWInterface.attributes"] == "Partial"
    assert statuses["IntrusionLayer.owner"] == "Partial"
    output = BytesIO()
    export_ftd_excel(SimpleNamespace(config=config, derived=build_ftd_derived_views(config),
                                     validation=SimpleNamespace(issues=[])), output)
    output.seek(0)
    book = load_workbook(output, read_only=True, data_only=True)
    try:
        rows = list(book["Interfaces"].iter_rows(values_only=True))
        column = rows[2].index("Native Interface Attributes")
        assert uid(2) in rows[3][column]
    finally:
        book.close()


def test_checksum_and_fingerprint_values_are_not_retained():
    config = map_deployment([
        ("objects", uid(1), "IPListObject", {"name": "List", "ipStr": "192.0.2.1", "md5Sum": "a" * 32}),
        ("objects", uid(2), "PKI_ExternalCA", {"name": "CA", "version": "3 (0x2)",
            "fingerprint_sha1": "b" * 40, "public_key_sha1": "c" * 40}),
    ], "1", "2")
    items = {item.source_id: item for item in config.native_resources}
    assert items[uid(1)].raw_extra["checksum_present"] is True
    ca = items[uid(2)].raw_extra
    assert ca["version"] == "3 (0x2)"
    assert ca["fingerprint_sha1_present"] and ca["public_key_sha1_present"]
    assert "a" * 32 not in repr(items[uid(1)].raw_extra)
    assert "b" * 40 not in repr(ca) and "c" * 40 not in repr(ca)
    assert interface_attribute_evidence({"domain": {"uuid": "invalid"}, "lastModifiedTime": True}) is None


def test_url_list_payload_is_separate_from_unverified_assignment():
    config = map_deployment([
        ("objects", uid(1), "URLListObject", {"name": "List", "entryStr": ""}),
    ], "1", "2")
    db = sqlite3.connect(":memory:")
    try:
        db.execute("CREATE TABLE raw_data (ref_id TEXT, type TEXT, data BLOB)")
        db.execute("INSERT INTO raw_data VALUES (?, ?, ?)", (
            uid(1), "URLListObjectData", "# Archived entries\nexample.test\nhttps://user:secret@example.test"))
        add_auxiliary_settings(config, auxiliary_records(db))
    finally:
        db.close()
    payload = next(item for item in config.native_resources
                   if item.source_attributes.get("resource_type") == "URLListObjectData")
    assert payload.raw_extra["entries"] == ["example.test"]
    assert payload.raw_extra["unverified_line_count"] == 1
    assert payload.raw_extra["reference_status"] == "ID_CANDIDATE"
    assert "secret" not in repr(payload)
