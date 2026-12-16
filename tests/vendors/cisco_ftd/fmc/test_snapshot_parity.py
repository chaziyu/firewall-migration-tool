import io
import json
from openpyxl import load_workbook

from fwmigrate.collection.contracts import CollectedSource, CollectionPart, CollectionStatus
from fwmigrate.collection.snapshot import make_snapshot
from fwmigrate.vendors.cisco_ftd.export.excel import export_ftd_excel
from fwmigrate.vendors.cisco_ftd.source_analysis import extract_cisco_ftd_source
from fwmigrate.vendors.cisco_ftd.web_report import build_ftd_preview


def _live_bundle() -> dict:
    return {
        "format": "cisco-fmc-rest-export-v1",
        "source": "fmc-rest-api",
        "management_mode": "fmc",
        "fmc_version": "7.6.0",
        "domain": {"id": "dom-1", "name": "Global"},
        "scope": {"type": "device", "domain_id": "dom-1", "device_ids": ["dev-1"]},
        "devices": [
            {
                "id": "dev-1",
                "name": "FTD-1",
                "type": "Device",
                "resources": {
                    "ftd_interfaces": [
                        {"id": "if-1", "name": "GigabitEthernet0/0", "ifname": "outside", "enabled": True}
                    ],
                    "ipv4_static_routes": [
                        {"id": "rt-1", "name": "Default", "gatewayAddress": "192.0.2.1"}
                    ],
                },
            }
        ],
        "objects": {
            "networkaddresses": [
                {"id": "n-1", "name": "Host-1", "type": "Host", "value": "10.0.0.10", "overridable": True}
            ],
            "network_address_overrides": [
                {
                    "id": "ovr-1",
                    "type": "Host",
                    "value": "10.20.0.10",
                    "overrides": {
                        "parent": {"id": "n-1", "name": "Host-1"},
                        "target": {"id": "dev-1", "name": "FTD-1", "type": "Device"},
                    },
                }
            ],
            "protocolportobjects": [
                {"id": "svc-1", "name": "HTTPS", "protocol": "TCP", "port": "443"}
            ],
            "policy_assignments": [
                {"id": "pa-1", "policy": {"id": "acp-1", "type": "AccessPolicy"}, "targets": [{"id": "dev-1"}]},
                {"id": "pa-2", "policy": {"id": "nat-1", "type": "FTDNatPolicy"}, "targets": [{"id": "dev-1"}]},
            ],
        },
        "access_policies": [
            {
                "id": "acp-1",
                "name": "Corp-ACP",
                "defaultAction": {"action": "BLOCK"},
                "rules": [
                    {
                        "id": "r-1",
                        "name": "Allow-HTTPS",
                        "action": "ALLOW",
                        "sourceNetworks": {"objects": [{"id": "n-1", "name": "Host-1"}]},
                        "destinationPorts": {"objects": [{"id": "svc-1", "name": "HTTPS"}]},
                    }
                ],
            }
        ],
        "nat_policies": [
            {
                "id": "nat-1",
                "name": "Corp-NAT",
                "auto_rules": [
                    {"id": "a-1", "name": "Static-Host", "natType": "STATIC", "originalNetwork": {"id": "n-1"}}
                ],
            }
        ],
        "collection": {
            "management_mode": "fmc",
            "status": "SUCCESS",
            "configuration_state": "configured",
            "parts": [{"name": "devices", "status": "SUCCESS", "complete": True, "count": 1}],
        },
    }


def test_live_collection_and_offline_read_config_produce_equivalent_results():
    bundle_json = json.dumps(_live_bundle())
    collected = CollectedSource(
        vendor_id="cisco_ftd",
        source_text=bundle_json,
        source_name="live-cisco-fmc.json",
        method="https",
        status=CollectionStatus.SUCCESS,
        metadata={
            "domain": "Global",
            "management_mode": "fmc",
            "fmc_version": "7.6.0",
            "scope": {"type": "device", "domain_id": "dom-1", "device_ids": ["dev-1"]},
            "configuration_state": "configured",
            "pending_changes": "no",
            "collection_status": "SUCCESS",
        },
        parts=(CollectionPart("devices", "SUCCESS", True, 1),),
    )
    snapshot_json = json.dumps(make_snapshot(collected))

    # Live path analyzes inner bundle; offline Read Config ingests outer snapshot envelope.
    live_result = extract_cisco_ftd_source(collected.source_text)
    offline_result = extract_cisco_ftd_source(snapshot_json)

    assert live_result.config.model_dump(mode="python") == offline_result.config.model_dump(mode="python")
    assert live_result.derived.unresolved_references == offline_result.derived.unresolved_references
    assert live_result.derived.acp_inheritance == offline_result.derived.acp_inheritance
    assert live_result.derived.nat_ordering == offline_result.derived.nat_ordering
    assert live_result.derived.object_overrides == offline_result.derived.object_overrides
    assert live_result.validation.issues == offline_result.validation.issues

    live_preview = build_ftd_preview(live_result)
    offline_preview = build_ftd_preview(offline_result)
    assert live_preview == offline_preview

    live_buf, offline_buf = io.BytesIO(), io.BytesIO()
    export_ftd_excel(live_result, live_buf, source_name="live.json")
    export_ftd_excel(offline_result, offline_buf, source_name="live.json")
    live_buf.seek(0)
    offline_buf.seek(0)
    live_wb = load_workbook(live_buf, read_only=True)
    offline_wb = load_workbook(offline_buf, read_only=True)
    assert live_wb.sheetnames == offline_wb.sheetnames
    for sheet_name in live_wb.sheetnames:
        live_rows = [
            row for row in live_wb[sheet_name].iter_rows(values_only=True)
            if not (len(row) >= 2 and row[1] == "Generated UTC")
        ]
        offline_rows = [
            row for row in offline_wb[sheet_name].iter_rows(values_only=True)
            if not (len(row) >= 2 and row[1] == "Generated UTC")
        ]
        assert live_rows == offline_rows
