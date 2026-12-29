from fwmigrate.vendors.cisco_ftd.fmc.backup.inspection import _resource_details
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment


def test_discovery_preserves_only_explicit_safe_advanced_values():
    details = _resource_details("NetworkDiscovery", {
        "identityConfig": {"sources": [{"password": "do-not-export"}],
                           "conflictSettings": {"autoResolve": 2, "generateConflict": 0}},
        "advancedConfig": {
            "general": {"captureBanners": 1, "updateInterval": 3600, "secret": "do-not-export"},
            "entityLimits": {"MaxPayloads": "100", "MaxHostServices": "bad"},
            "iocSettings": {"state": 3, "rules": [{"secret": "do-not-export"}]},
            "loggingConfig": {"networkDiscoveryLogging": [{}, {}]},
            "networkDiscoveryDataStorageSettings": {"hostTimeout": True},
        },
    })
    assert details["identity_config"] == {"source_count": 1, "autoResolve": 2, "generateConflict": 0}
    assert details["advanced_config"] == {
        "general": {"captureBanners": 1, "updateInterval": 3600},
        "entityLimits": {"MaxPayloads": "100"},
        "iocSettings": {"state": 3, "rule_count": 1},
        "loggingConfig": {"networkDiscoveryLogging_count": 2},
    }
    assert "do-not-export" not in repr(details)


def test_discovery_missing_and_invalid_sections_are_not_defaults():
    assert _resource_details("NetworkDiscovery", {"advancedConfig": None, "identityConfig": []}) == {}


def test_discovery_settings_are_reported_as_partial():
    uid = "00000000-0000-0000-0000-000000000001"
    config = map_deployment([("policies", uid, "NetworkDiscovery", {
        "uuid": uid, "name": "Discovery", "identityConfig": {"sources": []},
        "advancedConfig": {"general": {"updateInterval": 3600}},
    })], "1", "2")
    outcomes = {row["name"]: row["status"] for row in config.source_metadata["field_accounting"]}
    assert outcomes["NetworkDiscovery.identityConfig"] == "Partial"
    assert outcomes["NetworkDiscovery.advancedConfig"] == "Partial"


def test_interface_native_group_is_a_label_not_a_uuid_reference():
    uid = "00000000-0000-0000-0000-000000000001"
    config = map_deployment([("objects", uid, "NGFWInterface", {
        "uuid": uid, "name": "Interface", "group": "Default",
    })], "1", "2")
    assert config.device_interfaces[0].source_attributes["native_group"] == "Default"
    outcomes = {row["name"]: row["status"] for row in config.source_metadata["field_accounting"]}
    assert outcomes["NGFWInterface.group"] == "Extracted"
