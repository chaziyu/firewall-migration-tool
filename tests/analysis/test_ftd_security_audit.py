"""Offline FMC audit checks must never treat missing evidence as an insecure default."""
from datetime import datetime, timezone

from fwmigrate.vendors.cisco_ftd.model.source import CiscoFTDConfig
from fwmigrate.vendors.cisco_ftd.security_audit import build_ftd_overview, build_ftd_security_audit


def test_public_management_requires_matching_interface_and_explicit_access():
    config = CiscoFTDConfig.model_validate({
        "source_plane": "fmc-backup",
        "interfaces": [
            {"name": "Ethernet1/1", "nameif": "outside", "ip": "8.8.8.8"},
            {"name": "Ethernet1/2", "nameif": "inside", "ip": "10.1.1.1"},
            {"name": "Ethernet1/3", "nameif": "disabled", "ip": "1.1.1.1", "shutdown": True},
        ],
        "management_settings": [
            {"name": "ssh", "setting": "ssh access", "values": ["0.0.0.0", "0.0.0.0", "outside"]},
            {"name": "http", "setting": "http access", "values": ["192.168.1.0", "255.255.255.0", "outside"]},
            {"name": "server", "setting": "http server", "values": ["enabled", "8443"]},
            {"name": "ssh", "setting": "ssh access", "values": ["0.0.0.0", "0.0.0.0", "inside"]},
            {"name": "ssh", "setting": "ssh access", "values": ["0.0.0.0", "0.0.0.0", "disabled"]},
        ],
    })
    result = build_ftd_overview(config)
    assert result["exposure_coverage"] == "limited"
    assert len(result["exposure"]) == 1
    finding = result["exposure"][0]
    assert finding["interface"] == "outside"
    assert finding["severity"] == "critical"
    assert finding["display_protocols"] == ["SSH (22)", "HTTPS (8443)"]
    assert finding["targets"] == []
    config.management_settings[2].values = ["disabled"]
    assert build_ftd_overview(config)["exposure"][0]["protocols"] == ["SSH"]


def test_missing_and_conflicting_management_evidence():
    config = CiscoFTDConfig.model_validate({
        "interfaces": [{"name": "eth1", "nameif": "outside", "ip": "8.8.8.8"}],
        "management_settings": [
            {"name": "http", "setting": "http access", "values": ["0.0.0.0", "0.0.0.0", "outside"]},
        ],
    })
    assert build_ftd_overview(config)["exposure_coverage"] == "unavailable"
    assert build_ftd_overview(config)["exposure"] == []
    assert build_ftd_overview(CiscoFTDConfig())["posture"]["disk"] == "Not reported"


def test_explicit_policy_and_certificate_findings_only():
    plane = "fmc-backup"
    config = CiscoFTDConfig.model_validate({
        "source_plane": plane,
        "access_control_policies": [{"source_plane": plane, "name": "ACP", "rules": [
            {"source_plane": plane, "name": "unknown", "enabled": True, "action": "ALLOW"},
            {"source_plane": plane, "name": "trust", "enabled": True, "action": "TRUST"},
            {"source_plane": plane, "name": "logging", "enabled": True, "action": "ALLOW", "log_begin": False, "log_end": False},
            {"source_plane": plane, "name": "disabled", "enabled": False, "action": "TRUST"},
            {"source_plane": plane, "name": "unknown-enabled", "action": "TRUST"},
        ]}],
        "access_control_default_actions": [{"source_plane": plane, "name": "default", "action": "TRUST"}],
        "certificates": [
            {"source_plane": plane, "name": "expired", "validity": {"notBefore": "2024-01-01", "notAfter": "2025-01-01"}},
            {"source_plane": plane, "name": "unknown"},
        ],
    })
    result = build_ftd_security_audit(config, now=datetime(2026, 12, 25, tzinfo=timezone.utc))
    findings = {row["category"]: row for row in result["quick_audit"]["findings"]}
    assert findings["Trust rules bypass inspection"]["affected_items"] == ["ACP / trust"]
    assert findings["Connection logging disabled"]["count"] == 1
    assert findings["Permissive ACP default action"]["count"] == 1
    assert "Broad ACP allow rules" not in findings
    assert "Allow rule without assigned intrusion policy" not in findings
    assert result["hygiene"]["counts"] == {"unused": 0, "disabled": 1, "broad": 0, "extra": 1}
    assert result["certificate_summary"]["expired"] == 1
    assert result["certificates"][1]["status"] == "Unverified"


def test_selected_native_interface_and_dns_evidence_are_projected():
    from fwmigrate.vendors.cisco_ftd.web_report.shared import _public_source_metadata

    device = "selected-device"
    config = CiscoFTDConfig.model_validate({
        "source_plane": "fmc-backup",
        "source_metadata": {"archived_device_evidence": {"device_uuid_candidate": device}},
        "device_interfaces": [
            {"name": "outside", "source_id": "outside", "source_plane": "fmc-backup", "device_id": device, "address": "8.8.8.8/24"},
            {"name": "other", "source_id": "other", "source_plane": "fmc-backup", "device_id": "other-device", "address": "1.1.1.1/24"},
        ],
        "management_settings": [
            {"name": "ssh", "setting": "ssh access", "values": ["0.0.0.0", "0.0.0.0", "outside"]},
            {"name": "ssh", "setting": "ssh access", "values": ["0.0.0.0", "0.0.0.0", "other"]},
            {"name": "dns servers", "setting": "dns servers", "values": ["DefaultDNS", "10.0.0.53"],
             "source_attributes": {"source_plane": "fmc-backup-lina"}},
            {"name": "dns servers", "setting": "dns servers", "values": ["DefaultDNS", "10.0.0.54"],
             "source_attributes": {"source_plane": "fmc-backup-lina"}},
            {"name": "dns", "setting": "dhcp dns", "values": ["10.0.0.99"],
             "source_attributes": {"source_plane": "fmc-backup-lina"}},
        ],
    })
    overview = build_ftd_overview(config)
    assert overview["exposure_coverage"] == "limited"
    assert [row["interface"] for row in overview["exposure"]] == ["outside"]
    assert _public_source_metadata(config)["lina_dns_groups"] == {"DefaultDNS": ["10.0.0.53", "10.0.0.54"]}
    config.source_metadata["archived_device_evidence"] = {}
    assert build_ftd_overview(config)["exposure_coverage"] == "unavailable"
