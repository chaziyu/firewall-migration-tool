"""Regression coverage for omitted FortiOS SD-WAN zones."""

from fwmigrate.vendors.fortigate.model.sdwan import FGSDWAN, FGSDWANMember, FGSDWANZone
from fwmigrate.vendors.fortigate.relationships.sdwan import resolve_sdwan_member_zone


def test_default_membership_preserves_raw_source():
    member = FGSDWANMember(seq_num=1, interface="wan2")
    sdwan = FGSDWAN(
        zones=[FGSDWANZone(name="virtual-wan-link"), FGSDWANZone(name="overlay")],
        members=[member],
    )
    before = member.model_dump()
    assert resolve_sdwan_member_zone(sdwan, member) == ("virtual-wan-link", "Default")
    assert member.model_dump() == before


def test_explicit_and_invalid_zone_membership():
    sdwan = FGSDWAN(zones=[FGSDWANZone(name="overlay")])
    explicit = FGSDWANMember(seq_num=1, interface="tunnel", zone="overlay")
    missing = FGSDWANMember(seq_num=2, interface="wan2", zone="missing")
    omitted = FGSDWANMember(seq_num=3, interface="wan3")
    malformed = FGSDWANMember(seq_num=4, interface="wan4", explicit_fields={"zone"})
    assert resolve_sdwan_member_zone(sdwan, explicit) == ("overlay", "Explicit")
    assert resolve_sdwan_member_zone(sdwan, missing) == ("missing", "Unresolved")
    assert resolve_sdwan_member_zone(sdwan, omitted) == ("virtual-wan-link", "Unresolved")
    assert resolve_sdwan_member_zone(sdwan, malformed) == (None, "Not reported")
    duplicate = FGSDWAN(zones=[FGSDWANZone(name="virtual-wan-link")] * 2)
    assert resolve_sdwan_member_zone(duplicate, omitted) == ("virtual-wan-link", "Ambiguous")
