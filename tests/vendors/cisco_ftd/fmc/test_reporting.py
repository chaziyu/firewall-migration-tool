import io
import json
from openpyxl import load_workbook

from fwmigrate.vendors.cisco_ftd.export.excel import export_ftd_excel
from fwmigrate.vendors.cisco_ftd.source_analysis import extract_cisco_ftd_source
from fwmigrate.vendors.cisco_ftd.web_report import build_ftd_preview


def test_ui_preview_and_excel_share_resolved_fmc_data_and_counts():
    bundle = {
        "format": "cisco-fmc-rest-export-v1",
        "source": "fmc-rest-api",
        "fmc_version": "7.6.0",
        "domain": {"id": "dom-1", "name": "Global"},
        "devices": [{"id": "dev-1", "name": "FTD-1", "resources": {}}],
        "objects": {
            "networkaddresses": [
                {"id": "n-1", "name": "Host-1", "type": "Host", "value": "10.0.0.1"}
            ],
            "protocolportobjects": [
                {"id": "svc-1", "name": "HTTPS", "protocol": "TCP", "port": "443"}
            ],
            "policy_assignments": [
                {"id": "pa-1", "policy": {"id": "acp-1", "type": "AccessPolicy"}, "targets": [{"id": "dev-1"}]}
            ],
        },
        "access_policies": [
            {
                "id": "acp-1",
                "name": "Corp-ACP",
                "rules": [{"id": "r-1", "name": "Allow-HTTPS", "action": "ALLOW"}],
            }
        ],
        "nat_policies": [
            {
                "id": "nat-1",
                "name": "Corp-NAT",
                "manual_rules_before_auto": [{"id": "m-1", "name": "NAT-1", "natType": "STATIC"}],
            }
        ],
        "collection": {
            "status": "SUCCESS",
            "configuration_state": "configured",
            "parts": [{"name": "devices", "status": "SUCCESS", "complete": True, "count": 1}],
        },
    }

    result = extract_cisco_ftd_source(json.dumps(bundle))
    preview = build_ftd_preview(result)

    assert preview["fmc_resolution"]["fmc_version"] == "7.6.0"
    assert preview["fmc_resolution"]["domain_name"] == "Global"
    assert preview["fmc_resolution"]["completeness_dimensions"]["extraction_completeness"] == "complete"
    assert preview["fmc_resolution"]["device_scope"]["devices"]["dev-1"]["applicable_access_policy_ids"] == ("acp-1",)

    buf = io.BytesIO()
    export_ftd_excel(result, buf, source_name="fmc.json")
    buf.seek(0)
    wb = load_workbook(buf, read_only=True)
    summary_text = "\n".join(
        str(cell) for row in wb["Summary"].iter_rows(values_only=True) for cell in row if cell is not None
    )
    assert "7.6.0" in summary_text
    assert "Global" in summary_text
    assert "complete" in summary_text
    assert preview["summary"]["acp_rules"] == 1
    assert preview["summary"]["nat_rules"] == 1


def test_ftd_addresses_project_shared_semantics_in_full_and_deferred_reports():
    bundle = {
        "format": "cisco-fmc-rest-export-v1",
        "source": "fmc-rest-api",
        "domain": {"id": "dom-1", "name": "Global"},
        "objects": {"networkaddresses": [
            {"id": "host", "name": "Host", "type": "Host", "value": "192.0.2.1"},
            {"id": "subnet", "name": "Subnet", "type": "Network", "value": "192.0.2.0/24"},
            {"id": "single", "name": "Single", "type": "Network", "value": "2001:db8::1/128"},
            {"id": "range", "name": "Range", "type": "Range", "value": "192.0.2.1-192.0.2.10"},
            {"id": "fqdn", "name": "DNS", "type": "FQDN", "value": "example.test"},
        ]},
    }
    result = extract_cisco_ftd_source(json.dumps(bundle))
    full = build_ftd_preview(result)["sections"]["addresses"]
    deferred = build_ftd_preview(result, detail_section="addresses")["rows"]
    expected = {"Host": "ip_host", "Subnet": "ip_subnet", "Single": "ip_host",
                "Range": "ip_range", "DNS": "fqdn"}
    assert {row["name"]: row["address_kind"] for row in full} == expected
    assert {row["name"]: row["address_kind"] for row in deferred} == expected
    assert next(row for row in deferred if row["name"] == "Host")["type"] == "Host"
