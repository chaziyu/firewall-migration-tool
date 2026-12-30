from fwmigrate.vendors.cisco_ftd.fmc.backup.lina_system import add_system_evidence
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment
from fwmigrate.vendors.cisco_ftd.model.system.management import CiscoFTDManagementSetting
from fwmigrate.vendors.cisco_ftd.model import CiscoFTDNativeResource
from fwmigrate.vendors.cisco_ftd.model.policies.access_control import CiscoFTDAccessControlLoggingSetting
from fwmigrate.vendors.cisco_ftd.policy_reporting import access_logging_rows
from fwmigrate.vendors.cisco_ftd.system_reporting import (
    interface_setting_rows,
    protocol_inspection_rows,
    routing_setting_rows,
    system_configuration_rows,
)


def test_device_identity_and_archived_metadata_remain_available():
    config = map_deployment([], "example", "1")
    config.management_settings.extend([
        CiscoFTDManagementSetting(name="identity", setting="device_info", typed_values={
            "name": "device-a", "serial_number": "serial-a", "other": "evidence"}),
        CiscoFTDManagementSetting(name="policy", setting="NGFWPolicy", typed_values={
            "mode": "routed", "containerSerialNo": "serial-a", "interfaceList[0]": "id-a"}),
    ])
    rows = list(system_configuration_rows(config))
    identity = [row for row in rows if row["category"] == "Device Identity"]
    assert len(identity) == 3
    assert next(row for row in identity if row["value"] == "serial-a")["presentation"]["visibility"] == "primary"
    assert next(row for row in rows if row["value"] == "id-a")["presentation"]["visibility"] == "evidence"
    assert next(row for row in rows if row["value"] == "routed")["presentation"]["visibility"] == "primary"


def test_typed_system_projection_keeps_context_and_excludes_secrets():
    config = map_deployment([], "example", "1")
    add_system_evidence(config, "\n".join([
        "timeout conn 1:00:00 uauth 0:05:00 absolute udp 0:02:00",
        "logging host outside 192.0.2.1 udp/514",
        "snmp-server host outside 192.0.2.2 trap community 8 secret-marker version 3 user-marker udp-port 162",
        "no failover",
        "mtu outside 1500",
        "router ospf 1",
        " network 192.0.2.0 255.255.255.0 area 0",
    ]), "config")
    rows = list(system_configuration_rows(config))
    timeouts = {r["setting"]: r for r in rows if r["category"] == "Session Timeouts"}
    assert timeouts["uauth"]["qualifier"] == "absolute"
    assert timeouts["conn"]["value"] == "1:00:00"
    snmp = next(r for r in rows if r["setting"] == "snmp host")
    assert snmp["value"] == "192.0.2.2"
    assert "version 3" in snmp["qualifier"]
    assert "udp port 162" in snmp["qualifier"]
    assert "secret-marker" not in config.model_dump_json()
    assert "user-marker" not in config.model_dump_json()
    assert any(r["setting"] == "failover enabled" and r["value"] is False for r in rows)
    assert all(r["setting"] != "mtu" for r in rows)
    assert list(interface_setting_rows(config))[0]["value"] == 1500
    assert list(routing_setting_rows(config))


def test_projection_preserves_conflicts_and_duplicate_provenance():
    config = map_deployment([], "example", "1")
    add_system_evidence(config, "logging enable\nlogging enable\nno logging enable", "config")
    rows = [r for r in system_configuration_rows(config) if r["setting"] == "logging enabled"]
    assert len(rows) == 2
    assert rows[0]["value"] is True
    assert len(rows[0]["source_refs"]) == 2
    assert rows[1]["value"] is False
    assert list(protocol_inspection_rows(config)) == []


def test_unknown_timeout_pairs_remain_partial_evidence():
    config = map_deployment([], "example", "1")
    add_system_evidence(config, "timeout future-mode 0:01:00 conn 0:02:00", "config")
    rows = list(system_configuration_rows(config))
    assert any(r["setting"] == "future-mode" and r["status"] == "Partial" for r in rows)
    assert any(r["setting"] == "conn" and r["value"] == "0:02:00" for r in rows)


def test_logging_destination_requires_unique_matching_scope():
    config = map_deployment([], "example", "1")
    for domain in ("domain-a", "domain-b"):
        config.management_settings.append(CiscoFTDManagementSetting(
            name="alert", setting="AlertConfig", typed_values={"type": "Syslog", "syslog.host": domain},
            source_attributes={"source_id": "alert-id", "source_context": "revision", "domain_id": domain}))
    config.access_control_logging_settings.append(CiscoFTDAccessControlLoggingSetting(
        source_plane="fmc-backup-vms", source_context="revision", domain_id="domain-a",
        policy_name="Policy", policy_id="policy-id", raw_extra={"syslogServer": "alert-id"}))
    row = list(access_logging_rows(config))[0]
    assert row["syslogServer_host"] == "domain-a"
    config.access_control_logging_settings[0].domain_id = None
    row = list(access_logging_rows(config))[0]
    assert row["syslogServer_status"] == "Unverified"
    assert "syslogServer_host" not in row


def test_presentation_uses_native_fields_for_structured_entities():
    config = map_deployment([], "example", "1")
    for kind, category, fields in (
        ("PixFailoverIntfMonitorTable", "High availability",
         {"PixFailoverIntfName": "inside", "PixFailoverIntfMonitored": False}),
        ("PixSyslogSetupMessageTable", "Logging", {"PixSyslogMsgID": 123, "PixSyslogMsgSuppressed": True}),
        ("PixSnmpManagementStationTable", "SNMP", {"PixSnmpManagementStationIpAddr": "192.0.2.1"}),
    ):
        config.native_resources.append(CiscoFTDNativeResource(
            name=kind, source_id=kind, source_plane="fmc-backup-vms", source_context="revision:1",
            source_attributes={"resource_type": "VMSPlatformSetting", "native_type": kind},
            raw_extra={"category": category, "typed_fields": fields}))
    rows = list(system_configuration_rows(config))
    entities = {row["presentation"]["entity"]: row["presentation"]["fields"] for row in rows}
    assert entities["interface_monitor"] == {"interface": "inside", "monitored": False}
    assert entities["message_override"] == {"message_id": 123, "suppressed": True}
    assert entities["snmp_station"]["host"] == "192.0.2.1"
