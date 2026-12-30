from fwmigrate.vendors.cisco_ftd.model import CiscoFTDNetworkAddress, CiscoFTDNetworkGroup, CiscoFTDReference
from fwmigrate.vendors.cisco_ftd.relationships.references import (
    FTDReferenceKind,
    FTDReferenceResolver,
    FTDReferenceScope,
)


def test_reference_index_uses_typed_scope_and_keeps_archive_revisions_separate():
    target = CiscoFTDNetworkAddress(
        source_plane="fmc-backup",
        source_id="native-address-1",
        name="Original Host",
        address_type="Host",
        value="192.0.2.1",
        source_attributes={"archive_id": "archive-1", "revision": "1"},
    )
    owner = CiscoFTDNetworkGroup(
        source_plane="fmc-backup",
        source_id="group-2",
        name="New Revision Group",
        members=[CiscoFTDReference(source_id="native-address-1")],
        source_attributes={"archive_id": "archive-1", "revision": "2"},
    )
    resolver = FTDReferenceResolver()

    resolver.register(FTDReferenceKind.NETWORK_ADDRESS, [target])
    resolver.resolve(
        owner,
        "members",
        owner.members[0],
        (FTDReferenceKind.NETWORK_ADDRESS,),
    )

    assert isinstance(resolver.key_scope(target), FTDReferenceScope)
    assert resolver.key_scope(target).revision != resolver.key_scope(owner).revision
    assert len(resolver.issues) == 1
    assert resolver.issues[0].status == "OUT_OF_SCOPE"
    assert resolver.issues[0].reason == "out-of-scope"


def test_reference_index_separates_device_scoped_ids_and_resolves_exact_device():
    device_a = CiscoFTDNetworkAddress(
        source_plane="fmc-rest",
        source_id="shared-id",
        name="Device A object",
        domain_id="domain-1",
        device_id="device-a",
    )
    device_b = device_a.model_copy(update={"name": "Device B object", "device_id": "device-b"})
    owner = CiscoFTDNetworkGroup(
        source_plane="fmc-rest",
        source_id="group-a",
        name="Device A group",
        domain_id="domain-1",
        device_id="device-a",
        members=[CiscoFTDReference(source_id="shared-id")],
    )
    resolver = FTDReferenceResolver()
    resolver.register(FTDReferenceKind.NETWORK_ADDRESS, [device_a, device_b])

    resolver.resolve(owner, "members", owner.members[0], (FTDReferenceKind.NETWORK_ADDRESS,))

    assert len(resolver.resolved) == 1
    assert resolver.resolved[0]["target_name"] == "Device A object"
    assert resolver.key_scope(device_a).device_id == "device-a"
    assert resolver.key_scope(device_a) != resolver.key_scope(device_b)


def test_domain_owner_does_not_globally_resolve_device_scoped_duplicate_ids():
    device_a = CiscoFTDNetworkAddress(
        source_plane="fmc-rest",
        source_id="shared-id",
        name="Device A object",
        domain_id="domain-1",
        device_id="device-a",
    )
    device_b = device_a.model_copy(update={"name": "Device B object", "device_id": "device-b"})
    owner = CiscoFTDNetworkGroup(
        source_plane="fmc-rest",
        source_id="domain-group",
        name="Domain group",
        domain_id="domain-1",
        members=[CiscoFTDReference(source_id="shared-id")],
    )
    resolver = FTDReferenceResolver()
    resolver.register(FTDReferenceKind.NETWORK_ADDRESS, [device_a, device_b])

    resolver.resolve(owner, "members", owner.members[0], (FTDReferenceKind.NETWORK_ADDRESS,))

    assert resolver.resolved == []
    assert resolver.issues[0].status == "OUT_OF_SCOPE"


def test_device_scoped_owner_can_resolve_domain_owned_definition():
    target = CiscoFTDNetworkAddress(
        source_plane="fmc-rest",
        source_id="domain-object",
        name="Shared domain object",
        domain_id="domain-1",
    )
    owner = CiscoFTDNetworkGroup(
        source_plane="fmc-rest",
        source_id="device-group",
        name="Device group",
        domain_id="domain-1",
        device_id="device-a",
        members=[CiscoFTDReference(source_id="domain-object")],
    )
    resolver = FTDReferenceResolver()
    resolver.register(FTDReferenceKind.NETWORK_ADDRESS, [target])

    resolver.resolve(owner, "members", owner.members[0], (FTDReferenceKind.NETWORK_ADDRESS,))

    assert len(resolver.resolved) == 1
    assert resolver.resolved[0]["target_id"] == "domain-object"
