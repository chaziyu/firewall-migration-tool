"""Pair-local TrafficMatch representation for PAN-OS 11.1 zone/policy/NAT overlap."""

from __future__ import annotations

from dataclasses import dataclass

from .address_space import AddressSpace, TriState


@dataclass(frozen=True, slots=True)
class PortRange:
    start: int
    end: int

    def __post_init__(self) -> None:
        if not (0 <= self.start <= self.end <= 65535):
            raise ValueError(f"Invalid port range {self.start}-{self.end}")

    def overlaps(self, other: PortRange) -> bool:
        return max(self.start, other.start) <= min(self.end, other.end)


@dataclass(frozen=True, slots=True)
class TrafficMatch:
    source_context: str | None
    from_zones: tuple[str, ...] = ()
    to_zones: tuple[str, ...] = ()
    from_unknown: bool = False
    to_unknown: bool = False
    address_family: str = "ipv4"
    source_space: AddressSpace = AddressSpace.any_v4()
    destination_space: AddressSpace = AddressSpace.any_v4()
    protocols: tuple[int, ...] = ()
    protocol_unknown: bool = False
    source_ports: tuple[PortRange, ...] = ()
    destination_ports: tuple[PortRange, ...] = ()
    ports_unknown: bool = False
    schedule: str | None = None
    schedule_unknown: bool = False

    def overlaps(self, other: TrafficMatch) -> TriState:
        if self.source_context != other.source_context:
            return TriState.FALSE
        checks: list[TriState] = []
        for a, b, au, bu in (
            (self.from_zones, other.from_zones, self.from_unknown, other.from_unknown),
            (self.to_zones, other.to_zones, self.to_unknown, other.to_unknown),
        ):
            if au or bu:
                checks.append(TriState.UNKNOWN)
            elif not a or not b:
                checks.append(TriState.TRUE)
            else:
                checks.append(TriState.TRUE if set(a) & set(b) else TriState.FALSE)
        checks.append(self.source_space.overlaps(other.source_space))
        checks.append(self.destination_space.overlaps(other.destination_space))
        if self.protocol_unknown or other.protocol_unknown:
            checks.append(TriState.UNKNOWN)
        elif self.protocols and other.protocols:
            checks.append(TriState.TRUE if set(self.protocols) & set(other.protocols) else TriState.FALSE)
        if self.ports_unknown or other.ports_unknown:
            checks.append(TriState.UNKNOWN)
        else:
            for ours, theirs in ((self.source_ports, other.source_ports), (self.destination_ports, other.destination_ports)):
                if ours and theirs:
                    checks.append(TriState.TRUE if any(p1.overlaps(p2) for p1 in ours for p2 in theirs) else TriState.FALSE)
        if (self.schedule_unknown or other.schedule_unknown
                or self.schedule != other.schedule and self.schedule is not None and other.schedule is not None):
            checks.append(TriState.UNKNOWN)
        if self.address_family != other.address_family:
            checks.append(TriState.UNKNOWN if "unknown" in {self.address_family, other.address_family} else TriState.FALSE)
        if any(c is TriState.FALSE for c in checks):
            return TriState.FALSE
        if any(c is TriState.UNKNOWN for c in checks):
            return TriState.UNKNOWN
        return TriState.TRUE
