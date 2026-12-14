import json

from fwmigrate.vendors.cisco_ftd.source_analysis import extract_cisco_ftd_source


def test_independent_accounting_four_dimensions_and_unsupported_diagnostics():
    bundle = {
        "format": "cisco-fmc-rest-export-v1",
        "source": "fmc-rest-api",
        "domain": {"id": "dom-1", "name": "Global"},
        "devices": [{"id": "dev-1", "name": "FTD-1", "resources": {}}],
        "objects": {
            "networkaddresses": [{"id": "n-1", "name": "Host-1", "type": "Host", "value": "10.0.0.1"}],
            "customsiurllists": [{"id": "si-1", "name": "Custom-URL-Feed"}],
            "policy_assignments": [
                {"id": "pa-1", "policy": {"id": "acp-1", "type": "AccessPolicy"}, "targets": [{"id": "dev-1"}]}
            ],
        },
        "access_policies": [
            {
                "id": "acp-1",
                "name": "ACP-1",
                "rules": [{"id": "r-1", "name": "Allow", "action": "ALLOW"}],
            }
        ],
        "collection": {
            "status": "SUCCESS",
            "configuration_state": "configured",
            "parts": [{"name": "devices", "status": "SUCCESS", "complete": True, "count": 1}],
        },
        "collection_evidence": {
            "deployment_evidence": {"deployable_devices": [{"device": {"id": "dev-1"}, "canBeDeployed": False}]}
        },
    }

    result = extract_cisco_ftd_source(json.dumps(bundle))
    dims = result.config.source_metadata["completeness_dimensions"]
    acct = result.config.source_metadata["extraction_accounting"]

    assert dims["collection_completeness"] == "success"
    # Even though collection succeeded, unsupported customsiurllists prevents "complete" extraction.
    assert dims["extraction_completeness"] == "partial"
    assert dims["device_applicability"] == "applicable"
    assert dims["configuration_state"] == "deployment_evidence_available"

    assert acct["source_count"] == 5
    assert acct["unsupported_count"] >= 1
    assert acct["failed_count"] == 0

    categories = {issue.category for issue in result.validation.issues}
    assert "unsupported-native-resource" in categories
