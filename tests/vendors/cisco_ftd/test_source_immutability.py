import io
import json
from dataclasses import replace

from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.export.excel import export_ftd_excel
from fwmigrate.vendors.cisco_ftd.model import CiscoFTDConfig, CiscoFTDNetworkAddress
from fwmigrate.vendors.cisco_ftd.source_analysis import analyze_ftd_config, extract_cisco_ftd_source
from fwmigrate.vendors.cisco_ftd.validation import validate_ftd_config
from fwmigrate.vendors.cisco_ftd.web_report import build_ftd_preview
from fwmigrate.vendors.cisco_ftd.where_used import FTDSearchIndex


def _fmc_snapshot():
    return {
        "format": "cisco-fmc-rest-export-v1",
        "source": "fmc-rest-api",
        "domain": {"id": "domain-1", "name": "Global"},
        "devices": [{"id": "device-1", "name": "FTD-1", "resources": {}}],
        "objects": {
            "networkaddresses": [
                {"id": "address-1", "name": "Host-1", "type": "Host", "value": "192.0.2.10"}
            ],
            "networkgroups": [
                {"id": "group-1", "name": "Servers", "objects": [{"id": "address-1", "type": "Network"}]}
            ],
        },
        "access_policies": [{
            "id": "policy-1",
            "name": "Policy-1",
            "rules": [{"id": "rule-1", "name": "Allow-Servers", "sourceNetworks": [{"id": "group-1"}]}],
        }],
        "collection": {
            "status": "SUCCESS",
            "configuration_state": "configured",
            "parts": [{"name": "devices", "status": "SUCCESS", "complete": True, "count": 1}],
        },
    }


def _assert_processing_paths_are_read_only(result):
    config = result.config

    def unchanged(operation):
        before = config.model_dump(mode="python")
        operation()
        assert config.model_dump(mode="python") == before

    unchanged(lambda: build_ftd_derived_views(config))
    unchanged(lambda: validate_ftd_config(config, result.derived))
    unchanged(lambda: build_ftd_preview(result))
    unchanged(lambda: build_ftd_preview(result, defer_details=True))

    def search():
        FTDSearchIndex(config, result.derived).search("192.0.2.10")

    unchanged(search)

    def export():
        export_ftd_excel(result, io.BytesIO(), source_name="snapshot.json")

    unchanged(export)


def test_derived_validation_preview_search_and_excel_preserve_source_facts():
    fdm = extract_cisco_ftd_source(json.dumps({
        "format": "cisco-fdm-rest-export-v1",
        "domain": {"id": "domain-1", "name": "Default"},
        "objects": {"networks": [{"id": "fdm-1", "name": "FDM Host", "value": "192.0.2.20"}]},
    }))
    cli = extract_cisco_ftd_source(
        "interface GigabitEthernet0/0\n nameif inside\nroute inside 0.0.0.0 0.0.0.0 192.0.2.1\n"
    )
    backup_config = CiscoFTDConfig(
        input_source_type="cisco-fmc-backup-v1",
        source_plane="fmc-backup",
        source_metadata={"archive_id": "archive-1", "revision": "368"},
        network_addresses=[CiscoFTDNetworkAddress(
            source_id="backup-1",
            source_plane="fmc-backup",
            source_context="archive:archive-1/revision:368",
            name="Backup Host",
            address_type="Host",
            value="198.51.100.20",
        )],
    )
    backup = analyze_ftd_config(backup_config, backup_context="archive:archive-1/revision:368")

    for result in (
        extract_cisco_ftd_source(json.dumps(_fmc_snapshot())),
        fdm,
        cli,
        backup,
    ):
        _assert_processing_paths_are_read_only(result)


def test_fmc_analysis_accounting_stays_out_of_config_and_keeps_report_projection():
    result = extract_cisco_ftd_source(json.dumps(_fmc_snapshot()))

    assert result.completeness_dimensions is not None
    assert result.extraction_accounting is not None
    assert "completeness_dimensions" not in result.config.source_metadata
    assert "extraction_accounting" not in result.config.source_metadata

    preview = build_ftd_preview(result)
    assert preview["fmc_resolution"]["completeness_dimensions"]["collection_completeness"] == "success"
    assert preview["source_metadata"]["completeness_dimensions"]["collection_completeness"] == "success"
    assert preview["source_metadata"]["extraction_accounting"]["source_count"] == result.extraction_accounting.source_count


def test_operation_diagnostics_keep_the_legacy_preview_projection():
    result = extract_cisco_ftd_source(json.dumps(_fmc_snapshot()))
    result = replace(
        result,
        processing_seconds={"analysis": 0.125},
        temporary_disk={"artifact_cache_hit": False, "selected_temporary_bytes": 32},
    )

    preview = build_ftd_preview(result)

    assert preview["source_metadata"]["processing_seconds"] == {"analysis": 0.125}
    assert preview["source_metadata"]["temporary_disk"] == {
        "artifact_cache_hit": False,
        "selected_temporary_bytes": 32,
    }
    assert "processing_seconds" not in result.config.source_metadata
    assert "temporary_disk" not in result.config.source_metadata
