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
