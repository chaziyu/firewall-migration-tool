import json

from fwmigrate.vendors.cisco_ftd.source_analysis import extract_cisco_ftd_source


def _override_bundle(*, incomplete_part: bool = False) -> dict:
    parts = [
        {
            "name": "network_address_overrides",
            "status": "FAILED" if incomplete_part else "SUCCESS",
            "complete": not incomplete_part,
            "count": 0 if incomplete_part else 2,
        }
    ]
    return {
        "format": "cisco-fmc-rest-export-v1",
        "source": "fmc-rest-api",
        "domain": {"id": "dom-1", "name": "Global"},
        "devices": [
            {"id": "dev-1", "name": "FTD-1", "resources": {}},
            {"id": "dev-2", "name": "FTD-2", "resources": {}},
        ],
        "objects": {
            "networkaddresses": [
                {
                    "id": "net-1",
                    "name": "Corp-Net",
                    "type": "Network",
                    "value": "10.0.0.0/24",
                    "overridable": True,
                }
            ],
            "network_address_overrides": [] if incomplete_part else [
                {
                    "id": "ovr-dom",
                    "type": "Network",
                    "value": "10.10.0.0/24",
                    "overrides": {
                        "parent": {"id": "net-1", "name": "Corp-Net"},
                        "target": {"id": "dom-1", "name": "Global", "type": "Domain"},
                    },
                },
                {
                    "id": "ovr-dev",
                    "type": "Network",
                    "value": "10.20.0.0/24",
                    "overrides": {
                        "parent": {"id": "net-1", "name": "Corp-Net"},
                        "target": {"id": "dev-1", "name": "FTD-1", "type": "Device"},
                    },
                },
            ],
        },
        "collection": {"status": "PARTIAL" if incomplete_part else "SUCCESS", "parts": parts},
    }


def test_object_override_precedence_preserves_base_domain_device_and_effective():
    result = extract_cisco_ftd_source(json.dumps(_override_bundle()))
    overrides = result.derived.object_overrides
    assert overrides is not None
    assert overrides.overrides_collection_complete is True

    resolved = overrides.objects["net-1"]
    assert resolved.base_value == "10.0.0.0/24"
    assert len(resolved.domain_overrides) == 1
    assert len(resolved.device_overrides) == 1

    # dev-1 has device override -> 10.20.0.0/24 (precedence: device > domain > base)
    eff_dev1 = resolved.effective_by_device["dev-1"]
    assert eff_dev1.base_value == "10.0.0.0/24"
    assert eff_dev1.domain_override_value == "10.10.0.0/24"
    assert eff_dev1.device_override_value == "10.20.0.0/24"
    assert eff_dev1.effective_value == "10.20.0.0/24"
    assert eff_dev1.status == "device_override"

    # dev-2 has no device override -> falls back to domain override 10.10.0.0/24
    eff_dev2 = resolved.effective_by_device["dev-2"]
    assert eff_dev2.domain_override_value == "10.10.0.0/24"
    assert eff_dev2.device_override_value is None
    assert eff_dev2.effective_value == "10.10.0.0/24"
    assert eff_dev2.status == "domain_override"


def test_incomplete_override_evidence_does_not_assume_base_is_effective():
    result = extract_cisco_ftd_source(json.dumps(_override_bundle(incomplete_part=True)))
    overrides = result.derived.object_overrides
    assert overrides is not None
    assert overrides.overrides_collection_complete is False

    resolved = overrides.objects["net-1"]
    assert resolved.base_value == "10.0.0.0/24"
    eff_dev1 = resolved.effective_by_device["dev-1"]
    assert eff_dev1.status == "incomplete_override_evidence"
    assert eff_dev1.effective_value is None
    assert "override_collection_incomplete" in eff_dev1.evidence
