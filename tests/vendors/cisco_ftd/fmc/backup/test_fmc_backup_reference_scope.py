from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment
from fwmigrate.vendors.cisco_ftd.model import CiscoFTDNetworkAddress, CiscoFTDNetworkGroup, CiscoFTDReference
from fwmigrate.vendors.cisco_ftd.relationships.references import FTDReferenceKind, FTDReferenceResolver

A = "12345678-1234-4123-8123-123456789abc"
B = "87654321-4321-4432-8432-abcdef123456"
C = "11111111-1111-4111-8111-111111111111"


def test_backup_scope_and_namespace_are_not_crossed():
    resolver = FTDReferenceResolver()
    def address(plane, context, domain):
        return CiscoFTDNetworkAddress(name="same", source_id=A, source_plane=plane,
                                      source_context=context, domain_id=domain)
    native = address("fmc-backup", "archive:1/revision:1", B)
    resolver.register(FTDReferenceKind.NETWORK_ADDRESS, [
        native, address("fmc-backup", "archive:1/revision:2", B),
        address("fmc-backup-lina", "archive:1/revision:1", B)])
    owner = CiscoFTDNetworkGroup(name="owner", source_plane="fmc-backup",
                                 source_context="archive:1/revision:1", domain_id=B)
    resolver.resolve(owner, "members", CiscoFTDReference(source_id=A), (FTDReferenceKind.NETWORK_ADDRESS,))
    resolver.resolve(owner, "members", CiscoFTDReference(name="same"), (FTDReferenceKind.NETWORK_ADDRESS,))
    assert len(resolver.resolved) == 2
    owner.domain_id = C
    resolver.resolve(owner, "members", CiscoFTDReference(source_id=A), (FTDReferenceKind.NETWORK_ADDRESS,))
    assert resolver.issues[-1].status == "OUT_OF_SCOPE"


def test_zone_sensor_scope_and_interface_domain():
    config = map_deployment([
        ("objects", A, "NGFWInterface", {"name": "outside", "deviceUuid": B,
            "attributes": {"domain": {"uuid": C, "literal": "Synthetic"}}}),
        ("objects", C, "SecurityZone", {"name": "zone", "interfaceGroup": False,
            "interfaces": [{"sensor_uuid": B, "interfaces": [{"interface_uuid": A}]}]}),
    ], "1", "2")
    ref = config.security_zones[0].interfaces[0]
    assert ref.source_attributes["device_id"] == B
    assert config.device_interfaces[0].domain_id == C
    derived = build_ftd_derived_views(config)
    assert any(r["field"] == "interfaces" and r["target_id"] == A for r in derived.resolved_references)
    ref.source_attributes["device_id"] = C
    assert build_ftd_derived_views(config).unresolved_references


def test_wrong_kind_and_duplicate_ids_are_not_resolved():
    resolver = FTDReferenceResolver()
    item = CiscoFTDNetworkAddress(name="host", source_id=A, source_plane="fmc-backup", source_context="r")
    resolver.register(FTDReferenceKind.NETWORK_ADDRESS, [item, item.model_copy()])
    owner = CiscoFTDNetworkGroup(name="group", source_plane="fmc-backup", source_context="r")
    resolver.resolve(owner, "members", CiscoFTDReference(source_id=A), (FTDReferenceKind.NETWORK_ADDRESS,))
    resolver.resolve(owner, "services", CiscoFTDReference(source_id=A), (FTDReferenceKind.SERVICE_OBJECT,))
    assert [issue.status for issue in resolver.issues] == ["AMBIGUOUS", "WRONG_KIND"]


def test_device_scope_requires_explicit_conflict_evidence():
    resolver = FTDReferenceResolver()
    from fwmigrate.vendors.cisco_ftd.model import CiscoFTDDeviceInterface

    owner = CiscoFTDNetworkGroup(name="zone", source_plane="fmc-backup", source_context="r")
    item = CiscoFTDDeviceInterface(name="interface", source_id=A, source_plane="fmc-backup",
                                  source_context="r", device_id=B)
    resolver.register(FTDReferenceKind.INTERFACE, [item])
    resolver.resolve(owner, "interfaces", CiscoFTDReference(source_id=A),
                     (FTDReferenceKind.INTERFACE,), scope=C)
    assert resolver.issues[-1].reason == "outside-device-scope"
    item.device_id = None
    resolver.resolve(owner, "interfaces", CiscoFTDReference(source_id=A),
                     (FTDReferenceKind.INTERFACE,), scope=C)
    assert resolver.issues[-1].status == "UNVERIFIED"


def test_scoped_zone_missing_interface_distinguishes_external_sensor():
    config = map_deployment([
        ("policies", A, "NGFWPolicy", {"deviceUuid": B}),
        ("objects", C, "SecurityZone", {"name": "zone", "interfaceGroup": False,
            "interfaces": [{"sensor_uuid": uid, "interfaces": [{"interface_uuid": A}]} for uid in (B, C)]}),
    ], "1", "2")
    assert [(x.status, x.device_id) for x in build_ftd_derived_views(config).unresolved_references] == [
        ("UNRESOLVED", B), ("OUT_OF_SCOPE", C)]


def test_native_category_uuid_and_rejected_definition():
    category = {"mnemonic": "synthetic", "index": "12", "state": "active", "deleted": 0, "to_be_deleted": 0}
    for deleted, count in ((0, 1), (1, 0)):
        config = map_deployment([
            ("objects", A.replace("-", ""), "CloudCategory", {**category, "deleted": deleted}),
            ("objects", B, "FirewallRule", {"name": "test", "action": "ALLOW",
                "urls": {"categories": [{"category": A}]}}),
            ("policies", C, "FirewallPolicy", {"name": "policy", "ruleSets": [{"rules": [B]}]}),
        ], "1", "2")
        derived = build_ftd_derived_views(config)
        assert len(config.url_categories) == count
        if count:
            assert config.url_categories[0].name == "synthetic"
            assert any(r["field"] == "url_categories" and r["target_id"] == A for r in derived.resolved_references)
        else:
            assert [i.status for i in derived.unresolved_references] == ["UNSUPPORTED_FORMAT"]


def test_native_single_label_and_dual_stack_group_require_explicit_values():
    config = map_deployment([
        ("objects", A, "NetworkObject", {"isGroup": False, "fqdnId": 42, "ip": ["internal"]}),
        ("objects", B, "NetworkObject", {"isGroup": True, "ip": ["0.0.0.0/0", "::/0"], "refUuids": [A, C]}),
        ("objects", C, "NetworkObject", {"name": "ignore.test", "isGroup": False, "ip": ["internal"]}),
    ], "1", "2")
    assert [x.value for x in config.network_addresses] == ["internal"]
    assert [x.value for x in config.network_groups[0].literal_members] == ["0.0.0.0/0", "::/0"]
    assert [i.status for i in build_ftd_derived_views(config).unresolved_references] == ["UNSUPPORTED_FORMAT"]
