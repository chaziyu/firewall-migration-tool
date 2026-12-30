from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.model import (
    CiscoFTDConfig,
    CiscoFTDDeviceInterface,
    CiscoFTDInterface,
    CiscoFTDNetworkAddress,
    CiscoFTDNetworkGroup,
    CiscoFTDReference,
    CiscoFTDSecurityZone,
)
from fwmigrate.vendors.cisco_ftd.source_analysis import FTDSourceResult
from fwmigrate.vendors.cisco_ftd.source_inventory import build_ftd_source_inventory
from fwmigrate.vendors.cisco_ftd.validation import validate_ftd_config
from fwmigrate.vendors.cisco_ftd.web_report import build_ftd_preview


def test_backup_reconciliation_consolidates_objects_interfaces_zones_and_out_of_scope_severity():
    config = CiscoFTDConfig(
        source_plane="fmc-backup",
        source_metadata={"archived_device_evidence": {"device_uuid_candidate": "dev-1", "policy_device_uuids": ["dev-1"]}},
        network_addresses=[
            CiscoFTDNetworkAddress(
                source_id="nat-1",
                name="Host_A",
                address_type="Host",
                value="10.0.0.1",
                source_plane="fmc-backup",
            ),
            CiscoFTDNetworkAddress(
                name="Host_A",
                address_type="Host",
                value="10.0.0.1/32",
                source_plane="fmc-backup-lina",
            ),
            CiscoFTDNetworkAddress(
                name="Host_Lina_Only",
                address_type="Host",
                value="10.0.0.2",
                source_plane="fmc-backup-lina",
            ),
        ],
        network_groups=[
            CiscoFTDNetworkGroup(
                source_id="grp-1",
                name="Grp_A",
                members=[CiscoFTDReference(source_id="nat-1", name="Host_A")],
                source_plane="fmc-backup",
            ),
            CiscoFTDNetworkGroup(
                name="Grp_A",
                members=[CiscoFTDReference(name="Host_A")],
                source_plane="fmc-backup-lina",
            ),
        ],
        device_interfaces=[
            CiscoFTDDeviceInterface(
                source_id="if-1",
                name="inside",
                device_id="dev-1",
                source_plane="fmc-backup",
                source_attributes={"physical_interface": "Ethernet1/1", "vlan_tag": 10},
            ),
            CiscoFTDDeviceInterface(
                source_id="if-other",
                name="inside",
                device_id="dev-2",
                source_plane="fmc-backup",
                source_attributes={"physical_interface": "Ethernet1/1", "vlan_tag": 10},
            ),
        ],
        interfaces=[
            CiscoFTDInterface(
                name="Ethernet1/1.10",
                nameif="inside",
                vlan_id=10,
                ip="10.1.1.1",
                mask="255.255.255.0",
                standby_ip="10.1.1.2",
                source_attributes={"source_plane": "fmc-backup-lina"},
            )
        ],
        security_zones=[
            CiscoFTDSecurityZone(
                source_id="zone-1",
                name="Trust",
                source_plane="fmc-backup",
                interfaces=[
                    CiscoFTDReference(source_id="if-1", source_attributes={"device_id": "dev-1"}),
                    CiscoFTDReference(source_id="if-remote", source_attributes={"device_id": "dev-remote"}),
                ],
            )
        ],
    )
    derived = build_ftd_derived_views(config)
    validation = validate_ftd_config(config, derived)
    result = FTDSourceResult(config, [], build_ftd_source_inventory(config), [], derived, validation)
    preview = build_ftd_preview(result)

    assert preview["summary"]["objects"]["addresses"] == 2
    assert preview["summary"]["objects"]["address_groups"] == 1
    assert preview["sections"]["addresses"][0]["reconciled"] is True
    assert preview["sections"]["addresses"][0]["source_planes"] == ["fmc-backup", "fmc-backup-lina"]

    ifaces = preview["sections"]["interfaces"]
    assert len(ifaces) == 1
    assert ifaces[0]["name"] == "Ethernet1/1.10"
    assert ifaces[0]["nameif"] == "inside"
    assert ifaces[0]["display_name"] == "inside"
    assert ifaces[0]["kind"] == "subinterface"
    assert ifaces[0]["mode"] == "routed"
    assert ifaces[0]["vlan_id"] == 10
    assert ifaces[0]["parent"] == "Ethernet1/1"
    assert ifaces[0]["ip"] == ["10.1.1.1/24", "standby:10.1.1.2"]
    assert ifaces[0]["zone"] == ["Trust"]
    assert ifaces[0]["reconciled"] is True

    assert preview["summary"]["validation"]["severity_counts"] == {"error": 0, "warning": 0, "info": 1}


def test_inventory_uses_typed_identity_for_evidence_matching_without_changing_public_id():
    record = CiscoFTDNetworkAddress(
        source_id="net-1",
        name="Typed Host",
        source_plane="fmc-rest-bundle",
        source_attributes={
            "source_provenance": {
                "source_plane": "fmc-rest-bundle",
                "source_path": "objects/networkaddresses",
                "record_position": 1,
                "occurrence": 0,
                "scope": {"ownership": "domain", "domain_id": "dom-1"},
            }
        },
    )
    config = CiscoFTDConfig(
        source_plane="fmc-rest-bundle",
        network_addresses=[record],
        unsupported_evidence=[{
            "source_plane": "fmc-rest-bundle",
            "source_path": "objects/networkaddresses",
            "source_id": "net-1",
            "domain_id": "dom-1",
            "occurrence": 0,
        }],
    )

    item = build_ftd_source_inventory(config)[0]
    assert item.requires_manual_review is True
    assert item.source_record_id == "fmc-rest-bundle/network-addresses/id=net-1"

    config.unsupported_evidence[0]["source_path"] = "objects/networkgroups"
    item = build_ftd_source_inventory(config)[0]
    assert item.requires_manual_review is False
