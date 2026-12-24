from fwmigrate.collection.cisco_ftd.fmc.backup_manifest import running_config_references
from fwmigrate.collection.cisco_ftd.fmc.backup_links import read_revision_links
from fwmigrate.collection.cisco_ftd.fmc.backup_sensor import parse_sensor_dump
from fwmigrate.vendors.cisco_ftd.fmc.backup.lina import _reconcile_interfaces
from fwmigrate.vendors.cisco_ftd.fmc.backup.lina_objects import add_lina_objects
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment
from fwmigrate.vendors.cisco_ftd.model import CiscoFTDInterface


def test_numeric_flags_fqdn_and_zone_are_mapped():
    uid = "12345678-1234-4123-8123-123456789abc"
    zone = "87654321-4321-4432-8432-abcdef123456"
    config = map_deployment([
        ("objects", uid, "NetworkObject", {"uuid": uid, "name": "dns", "isGroup": "0",
                                           "ip": ["example.test"], "fqdnId": 7}),
        ("objects", zone, "SecurityZone", {"name": "zone", "interfaceGroup": "0",
            "interfaces": [{"interfaces": [{"interface_uuid": uid}]}]}),
    ], "1", "2")
    assert config.network_addresses[0].address_type == "FQDN"
    assert config.security_zones[0].interfaces[0].source_id == uid


def test_sensor_dump_ignores_binary_columns():
    uid = "12345678-1234-4123-8123-123456789abc"
    raw = ("CREATE TABLE sensor (\n  `uid` varchar(36),\n  `name` varchar(64),\n"
           "  `ip` varchar(64),\n  `domain_uuid` binary(16)\n);\n"
           f"INSERT INTO sensor VALUES ('{uid}','test','192.0.2.1','").encode() + b"\xff');\n"
    assert parse_sensor_dump(raw)[uid]["name"] == "test"


def test_manifest_pairs_adjacent_map_entries_only():
    key = "com.cisco.nm.vms.provision.common.ConfigurationKey"
    entry = "com.cisco.nm.vms.provision.common.ArchiveFileEntry"
    xml = (f"<com.cisco.nm.vms.provision.common.DeviceConfig><map>"
           f"<{key}><__command>show running-config</__command></{key}>"
           f"<{entry}><fileName>cli</fileName></{entry}>"
           f"<{key}><__command>show version</__command></{key}>"
           f"<{entry}><fileName>other</fileName></{entry}></map></com.cisco.nm.vms.provision.common.DeviceConfig>")
    assert running_config_references(xml.encode()) == ("cli",)


def test_unique_interface_join_and_separate_lina_objects():
    uid = "12345678-1234-4123-8123-123456789abc"
    device = "87654321-4321-4432-8432-abcdef123456"
    config = map_deployment([("objects", uid, "NGFWInterface", {
        "name": "outside", "physicalInterface": "Ethernet0/0", "deviceUuid": device})], "1", "2")
    interface = CiscoFTDInterface(name="Ethernet0/0", nameif="outside", ip="192.0.2.1",
                                  mask="255.255.255.0", source_attributes={"device_id": device})
    assert _reconcile_interfaces(config, [interface]) == [interface]
    assert config.device_interfaces[0].address is None
    unmatched = _reconcile_interfaces(config, [interface], device_id=device)
    assert unmatched == [interface]
    assert config.device_interfaces[0].address is None
    assert config.source_metadata["lina_interface_reconciliation"][-1]["scope_verified"]
    config.device_interfaces[0] = config.device_interfaces[0].model_copy(update={"address": "192.0.2.1/255.255.255.0"})
    assert not _reconcile_interfaces(config, [interface], device_id=device)
    assert config.source_metadata["lina_interface_reconciliation"][-1]["deduplicated"]
    extra = interface.model_copy(update={"security_level": 50})
    assert _reconcile_interfaces(config, [extra], device_id=device) == [extra]
    add_lina_objects(config, "object network TEST\n host 192.0.2.2\n"
                     "object-group network GROUP\n network-object object TEST\n", "safe")
    assert config.network_addresses[0].source_plane == "fmc-backup-lina"
    assert config.network_groups[0].members[0].source_id == "lina:network:TEST"


def test_revision_links_require_matching_device(tmp_path):
    import sqlite3
    from uuid import UUID

    device = UUID("12345678-1234-4123-8123-123456789abc")
    policy = UUID("87654321-4321-4432-8432-abcdef123456")
    path = tmp_path / "policy.db"
    with sqlite3.connect(path) as connection:
        connection.execute("CREATE TABLE DEVICE_POLICY_MAP (DEVICE_UUID BLOB, POLICY_UUID BLOB)")
        connection.execute("INSERT INTO DEVICE_POLICY_MAP VALUES (?, ?)", (device.bytes, policy.bytes))
    assert read_revision_links(path, {str(device)})["links"] == [
        {"device_uuid": str(device), "policy_uuid": str(policy)}]
    assert read_revision_links(path, set())["links"] == []
