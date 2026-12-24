import json
import zipfile
import pytest

from fwmigrate.collection.cisco_ftd.fdm.archive import process_export_archive
from fwmigrate.collection.contracts import CollectionError


def test_archive_extracts_native_json_and_preserves_unknown_wrappers(tmp_path):
    zip_path = tmp_path / "export.zip"
    payload = [
        {"type": "metadata", "exportType": "FULL_EXPORT", "softwareVersion": "7.6.0", "apiVersion": "v7"},
        {"type": "networkobject", "id": "n1", "name": "Host1", "value": "192.0.2.1"},
        {"type": "customunsupportedwrapper", "id": "u1", "rawField": "preserved"},
    ]
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("config.json", json.dumps(payload))

    extracted = process_export_archive(str(zip_path))
    assert extracted["metadata"]["softwareVersion"] == "7.6.0"
    assert len(extracted["records"]) == 2
    assert extracted["records"][1]["type"] == "customunsupportedwrapper"


def test_archive_rejects_zip_slip_and_zip_bomb_and_malformed_json(tmp_path):
    slip_zip = tmp_path / "slip.zip"
    with zipfile.ZipFile(slip_zip, "w") as zf:
        zf.writestr("../../evil.json", "[]")
    with pytest.raises(CollectionError, match="path traversal"):
        process_export_archive(str(slip_zip))

    bomb_zip = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("big.json", "A" * 5000)
    with pytest.raises(CollectionError, match="decompressed size limit"):
        process_export_archive(str(bomb_zip), max_extracted_bytes=1024)

    bad_json_zip = tmp_path / "badjson.zip"
    with zipfile.ZipFile(bad_json_zip, "w") as zf:
        zf.writestr("config.json", "{not valid json")
    with pytest.raises(CollectionError, match="malformed JSON"):
        process_export_archive(str(bad_json_zip))
