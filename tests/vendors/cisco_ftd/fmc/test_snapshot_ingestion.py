import io
import json
import pytest

from fwmigrate.collection.contracts import CollectedSource, CollectionPart, CollectionStatus
from fwmigrate.collection.snapshot import FORMAT as SNAPSHOT_FORMAT, make_snapshot, sanitize_source
from fwmigrate.vendors.cisco_ftd.ingestion import detect_fmc_source_format, read_fmc_snapshot
from fwmigrate.vendors.cisco_ftd.model import CiscoFTDConfig
from fwmigrate.vendors.cisco_ftd.source_analysis import analyze_ftd_config, extract_cisco_ftd_source
from fwmigrate.web import create_app


def _sample_fmc_bundle(*, with_secret: bool = False) -> dict:
    bundle = {
        "format": "cisco-fmc-rest-export-v1",
        "source": "fmc-rest-api",
        "management_mode": "fmc",
        "fmc_version": "7.6.0",
        "domain": {"id": "dom-1", "name": "Global"},
        "scope": {"type": "device", "domain_id": "dom-1", "device_ids": ["dev-1"]},
        "devices": [{"id": "dev-1", "name": "FTD-1", "type": "Device", "resources": {}}],
        "objects": {
            "networkaddresses": [{"id": "net-1", "name": "LAN", "type": "Network", "value": "10.0.0.0/24"}],
        },
        "access_policies": [
            {
                "id": "acp-1",
                "name": "Corp-ACP",
                "defaultAction": {"action": "BLOCK"},
                "rules": [{"id": "r-1", "name": "Allow-LAN", "action": "ALLOW"}],
            }
        ],
        "nat_policies": [],
        "collection": {"status": "SUCCESS", "parts": []},
    }
    if with_secret:
        bundle["objects"]["realms"] = [{"id": "realm-1", "name": "AD", "bindPassword": "super-secret-password"}]
    return bundle


def test_format_detection_uses_content_not_extension():
    bundle_json = json.dumps(_sample_fmc_bundle())
    assert detect_fmc_source_format(bundle_json) == "cisco-fmc-rest-export-v1"

    legacy_json = json.dumps({"source": "fmc-rest-api", "devices": [], "objects": {}})
    assert detect_fmc_source_format(legacy_json) == "fmc-rest-legacy"

    snapshot = make_snapshot(
        CollectedSource(
            vendor_id="cisco_ftd",
            source_text=bundle_json,
            source_name="live-cisco-fmc.json",
            method="https",
            status=CollectionStatus.SUCCESS,
            metadata={"domain": "Global", "management_mode": "fmc", "fmc_version": "7.6.0"},
        )
    )
    assert detect_fmc_source_format(json.dumps(snapshot)) == SNAPSHOT_FORMAT
    assert detect_fmc_source_format('{"format": "checkpoint-export-v1"}') is None
    assert detect_fmc_source_format("not json") is None


def test_read_fmc_snapshot_preserves_metadata_and_accepts_legacy_bundle():
    inner = _sample_fmc_bundle()
    del inner["fmc_version"]
    del inner["scope"]
    del inner["collection"]

    snapshot = make_snapshot(
        CollectedSource(
            vendor_id="cisco_ftd",
            source_text=json.dumps(inner),
            source_name="live-cisco-fmc.json",
            method="https",
            status=CollectionStatus.PARTIAL,
            metadata={
                "domain": "Global",
                "management_mode": "fmc",
                "fmc_version": "7.6.0",
                "scope": {"type": "device", "domain_id": "dom-1", "device_ids": ["dev-1"]},
                "configuration_state": "configured",
                "pending_changes": "yes",
                "collection_status": "PARTIAL",
            },
            parts=(CollectionPart("devices", "SUCCESS", True, 1),),
        )
    )

    read_result = read_fmc_snapshot(json.dumps(snapshot))
    assert read_result.collected is not None
    assert read_result.payload["fmc_version"] == "7.6.0"
    assert read_result.payload["scope"] == {"type": "device", "domain_id": "dom-1", "device_ids": ["dev-1"]}
    assert read_result.payload["collection"]["status"] == "PARTIAL"

    extracted = extract_cisco_ftd_source(json.dumps(snapshot))
    assert extracted.config.source_metadata["fmc_version"] == "7.6.0"
    assert extracted.config.source_metadata["configuration_state"] == "configured"
    assert len(extracted.config.access_control_policies) == 1

    # Backward compatibility with standalone bundle
    standalone = read_fmc_snapshot(json.dumps(_sample_fmc_bundle()))
    assert standalone.collected is None
    assert standalone.payload["format"] == "cisco-fmc-rest-export-v1"


@pytest.mark.parametrize(
    "bad_input",
    [
        "{not-json",
        "[]",
        json.dumps({"format": "unknown-format"}),
        json.dumps({"format": SNAPSHOT_FORMAT, "vendor_id": "checkpoint", "source_text": "{}"}),
        json.dumps({"format": "cisco-fmc-rest-export-v1", "devices": "not-a-list"}),
    ],
)
def test_read_fmc_snapshot_rejects_malformed_or_unsupported_json(bad_input):
    with pytest.raises(ValueError):
        read_fmc_snapshot(bad_input)


def test_extract_cisco_ftd_source_decodes_top_level_json_once(monkeypatch):
    real_loads = json.loads
    calls: list[str] = []

    def _counting_loads(s, *args, **kwargs):
        calls.append(type(s).__name__)
        return real_loads(s, *args, **kwargs)

    monkeypatch.setattr(json, "loads", _counting_loads)

    bundle_json = json.dumps(_sample_fmc_bundle())
    calls.clear()
    bundle_result = extract_cisco_ftd_source(bundle_json)
    assert len(bundle_result.config.access_control_policies) == 1
    assert len(calls) == 1

    fdm_json = json.dumps(
        {
            "format": "cisco-fdm-rest-export-v1",
            "domain": {"id": "d1", "name": "Default"},
            "objects": {"networks": [{"id": "n1", "name": "LAN", "value": "10.0.0.0/24"}]},
            "collection": {"status": "SUCCESS", "parts": []},
        }
    )
    calls.clear()
    fdm_result = extract_cisco_ftd_source(fdm_json)
    assert fdm_result.config.source_plane == "fdm-rest-bundle"
    fdm_provenance = fdm_result.config.network_addresses[0].source_provenance
    assert fdm_provenance is not None
    assert fdm_provenance.source_path == "objects/networks"
    assert fdm_provenance.scope.ownership == "domain"
    assert len(calls) == 1
    calls.clear()
    device_fdm = extract_cisco_ftd_source(json.dumps({
        "format": "cisco-fdm-rest-export-v1",
        "objects": {"networks": [{"id": "n2", "name": "Device LAN", "deviceId": "dev-2"}]},
    })).config.network_addresses[0]
    assert device_fdm.source_scope.ownership == "device"
    assert device_fdm.source_scope.device_id == "dev-2"
    calls.clear()
    rest_config = extract_cisco_ftd_source(bundle_json).config
    rest_provenance = rest_config.network_addresses[0].source_provenance
    assert rest_provenance is not None
    assert rest_provenance.source_path == "objects/networkaddresses"
    assert rest_provenance.scope.domain_id == "dom-1"
    assert rest_config.access_control_policies[0].rules[0].source_provenance.parent_keys == ("acp-1",)

    snapshot_json = json.dumps(
        make_snapshot(
            CollectedSource(
                vendor_id="cisco_ftd",
                source_text=bundle_json,
                source_name="live-cisco-fmc.json",
                method="https",
                status=CollectionStatus.SUCCESS,
                metadata={"domain": "Global", "management_mode": "fmc", "fmc_version": "7.6.0"},
            )
        )
    )
    calls.clear()
    snap_result = extract_cisco_ftd_source(snapshot_json)
    assert len(snap_result.config.access_control_policies) == 1
    assert len(calls) == 2


def test_sanitizer_redacts_secrets_in_fmc_snapshot_and_bundle():
    bundle_json = json.dumps(_sample_fmc_bundle(with_secret=True))
    sanitized_bundle = sanitize_source("cisco_ftd", bundle_json)
    assert "super-secret-password" not in sanitized_bundle

    snapshot = make_snapshot(
        CollectedSource(
            vendor_id="cisco_ftd",
            source_text=bundle_json,
            source_name="live-cisco-fmc.json",
            method="https",
            status=CollectionStatus.SUCCESS,
            metadata={"domain": "Global", "management_mode": "fmc"},
        )
    )
    sanitized_snapshot = sanitize_source("cisco_ftd", json.dumps(snapshot))
    assert "super-secret-password" not in sanitized_snapshot


def test_downloaded_fmc_snapshot_uploads_and_analyzes_offline_via_web_api():
    bundle_json = json.dumps(_sample_fmc_bundle(with_secret=True))
    snapshot = make_snapshot(
        CollectedSource(
            vendor_id="cisco_ftd",
            source_text=bundle_json,
            source_name="live-cisco-fmc.json",
            method="https",
            status=CollectionStatus.SUCCESS,
            metadata={"domain": "Global", "management_mode": "fmc", "fmc_version": "7.6.0"},
            parts=(CollectionPart("devices", "SUCCESS", True, 1),),
        )
    )
    raw = json.dumps(snapshot).encode("utf-8")

    app = create_app()
    client = app.test_client()
    response = client.post(
        "/api/preview",
        data={
            "source_vendor": "auto",
            "file": (io.BytesIO(raw), "downloaded-fmc.json"),
        },
        content_type="multipart/form-data",
    )
    assert response.status_code == 200
    body = response.get_json()
    assert body["success"] is True
    assert body["vendor"] == "cisco_ftd"
    assert body["source_evidence"]["format"] == SNAPSHOT_FORMAT
    assert body["source_evidence"]["status"] == "SUCCESS"
    assert body["summary"]


def test_shared_analysis_preserves_archive_scope_and_partial_coverage():
    config = CiscoFTDConfig(source_plane="fmc-backup", input_source_type="cisco-fmc-backup-v1")
    stages = []
    result = analyze_ftd_config(
        config, backup_context="archive:1/revision:2", mark=stages.append,
    )

    assert result.config is config
    assert len(result.source_sections) == 1
    section = result.source_sections[0]
    assert section.path == "fmc-backup/source"
    assert section.source_context == "archive:1/revision:2"
    assert section.status.value == "PARTIAL"
    assert section.object_count_extracted == len(result.inventory_items)
    assert stages == ["derived_views", "inventory_and_validation"]


def test_rest_analysis_keeps_collection_accounting():
    result = extract_cisco_ftd_source(json.dumps(_sample_fmc_bundle()))

    assert result.config.source_plane == "fmc-rest-bundle"
    assert result.completeness_dimensions is not None
    assert result.extraction_accounting is not None
    assert "completeness_dimensions" not in result.config.source_metadata
    assert "extraction_accounting" not in result.config.source_metadata
    assert all(section.path != "fmc-backup/source" for section in result.source_sections)
