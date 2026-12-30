"""Configured SD-WAN member-to-zone relationship decisions."""

from ...model.network.sdwan import FGSDWANMember, FGSDWANSettings

DEFAULT_SDWAN_ZONE = "virtual-wan-link"


def resolve_sdwan_member_zone(
    sdwan: FGSDWANSettings, member: FGSDWANMember,
) -> tuple[str | None, str]:
    """Return the effective zone candidate and its resolution provenance.

    FortiOS 7.4 CLI guide: a member without a specified zone joins
    virtual-wan-link. A missing or duplicate zone definition in the
    supplied backup is not treated as a uniquely resolved relationship.
    """
    if member.zone:
        name = member.zone
        resolved_status = "Explicit"
    elif (
        member.zone is None
        and member.interface
        and member.seq_num is not None
        and "zone" not in member.explicit_fields
        and not any(
            key in member.raw_extra
            for key in ("zone", "unparsed_zone", "unsupported_append_zone")
        )
    ):
        name = DEFAULT_SDWAN_ZONE
        resolved_status = "Default"
    else:
        return None, "Not reported"

    matches = sum(zone.name == name for zone in sdwan.zones)
    if matches == 1:
        return name, resolved_status
    if matches > 1:
        return name, "Ambiguous"
    return name, "Unresolved"


__all__ = ["DEFAULT_SDWAN_ZONE", "resolve_sdwan_member_zone"]
