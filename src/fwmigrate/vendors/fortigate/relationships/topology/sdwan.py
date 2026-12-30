"""Configured SD-WAN member-to-zone relationship decisions."""

from collections import defaultdict
from dataclasses import dataclass

from ...model.network.sdwan import (
    FGSDWANHealthCheck,
    FGSDWANHealthCheckSLA,
    FGSDWANMember,
    FGSDWANSettings,
    FGSDWANZone,
)

DEFAULT_SDWAN_ZONE = "virtual-wan-link"


@dataclass(frozen=True, slots=True)
class SDWANSettingsIndex:
    """Parent-scoped configured SD-WAN selectors for one settings object."""

    zones_by_name: dict[str, tuple[FGSDWANZone, ...]]
    members_by_id: dict[int | None, tuple[FGSDWANMember, ...]]
    health_checks_by_name: dict[str, tuple[FGSDWANHealthCheck, ...]]
    sla_targets_by_parent_and_id: dict[tuple[int, int | None], tuple[FGSDWANHealthCheckSLA, ...]]


def build_sdwan_settings_index(sdwan: FGSDWANSettings) -> SDWANSettingsIndex:
    """Index children only within their owning SD-WAN settings object."""
    zones: dict[str, list[FGSDWANZone]] = defaultdict(list)
    members: dict[int | None, list[FGSDWANMember]] = defaultdict(list)
    health_checks: dict[str, list[FGSDWANHealthCheck]] = defaultdict(list)
    sla_targets: dict[tuple[int, int | None], list[FGSDWANHealthCheckSLA]] = defaultdict(list)
    for zone in sdwan.zones:
        zones[zone.name].append(zone)
    for member in sdwan.members:
        members[member.seq_num].append(member)
    for health in sdwan.health_checks:
        health_checks[health.name].append(health)
        for target in health.sla:
            sla_targets[(id(health), target.id)].append(target)
    return SDWANSettingsIndex(
        zones_by_name={name: tuple(items) for name, items in zones.items()},
        members_by_id={member_id: tuple(items) for member_id, items in members.items()},
        health_checks_by_name={name: tuple(items) for name, items in health_checks.items()},
        sla_targets_by_parent_and_id={key: tuple(items) for key, items in sla_targets.items()},
    )


def resolve_sdwan_service_sla(
    sdwan: FGSDWANSettings,
    sla: FGSDWANHealthCheckSLA,
    *,
    index: SDWANSettingsIndex | None = None,
) -> tuple[str, FGSDWANHealthCheckSLA | None]:
    """Resolve a service SLA selector inside its owning SD-WAN settings."""
    if not sla.health_check:
        return "Missing health check", None
    settings_index = index if index is not None else build_sdwan_settings_index(sdwan)
    health_checks = settings_index.health_checks_by_name.get(sla.health_check, ())
    if not health_checks:
        return "Missing health check", None
    if len(health_checks) > 1:
        return "Ambiguous health check", None
    if sla.id is None:
        return "Missing target ID", None
    targets = settings_index.sla_targets_by_parent_and_id.get((id(health_checks[0]), sla.id), ())
    if not targets:
        return "Missing target", None
    if len(targets) > 1:
        return "Ambiguous target", None
    return "Resolved", targets[0]


def resolve_sdwan_member_zone(
    sdwan: FGSDWANSettings, member: FGSDWANMember,
    *, index: SDWANSettingsIndex | None = None,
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

    settings_index = index if index is not None else build_sdwan_settings_index(sdwan)
    matches = len(settings_index.zones_by_name.get(name, ()))
    if matches == 1:
        return name, resolved_status
    if matches > 1:
        return name, "Ambiguous"
    return name, "Unresolved"


__all__ = [
    "DEFAULT_SDWAN_ZONE",
    "SDWANSettingsIndex",
    "build_sdwan_settings_index",
    "resolve_sdwan_member_zone",
    "resolve_sdwan_service_sla",
]
