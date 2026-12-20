"""Pair-local TrafficMatch representation with exact set/overlap semantics."""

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

    def intersection(self, other: PortRange) -> PortRange | None:
        lo = max(self.start, other.start)
        hi = min(self.end, other.end)
        return PortRange(lo, hi) if lo <= hi else None


@dataclass(frozen=True, slots=True)
class TrafficMatch:
    """Normalized traffic match predicate used across ACL, NAT, Egress, and Safety validation."""

    source_context: str | None
    ingress_interfaces: tuple[str, ...] = ()  # empty = any/unknown based on ingress_unknown
    egress_interfaces: tuple[str, ...] = ()
    ingress_unknown: bool = False
    egress_unknown: bool = False
    address_family: str = "ipv4"  # "ipv4" | "ipv6" | "unknown"
    source_space: AddressSpace = AddressSpace.any_v4()
    destination_space: AddressSpace = AddressSpace.any_v4()
    protocols: tuple[int, ...] = ()  # empty means all IP protocols unless protocol_unknown
    protocol_unknown: bool = False
    source_ports: tuple[PortRange, ...] = ()  # empty means any
    destination_ports: tuple[PortRange, ...] = ()  # empty means any
    ports_unknown: bool = False
    icmp_type: int | None = None
    icmp_code: int | None = None
    schedule: str | None = None
    schedule_unknown: bool = False
    direction: str = "ingress"

    @staticmethod
    def _set_overlaps(a: tuple[str, ...], b: tuple[str, ...], a_unk: bool, b_unk: bool) -> TriState:
        if a_unk or b_unk:
            return TriState.UNKNOWN
        if not a or not b:
            return TriState.TRUE
        return TriState.TRUE if bool(set(a) & set(b)) else TriState.FALSE

    @staticmethod
    def _ports_overlap(a: tuple[PortRange, ...], b: tuple[PortRange, ...], unk: bool) -> TriState:
        if unk:
            return TriState.UNKNOWN
        if not a or not b:
            return TriState.TRUE
        return TriState.TRUE if any(pa.overlaps(pb) for pa in a for pb in b) else TriState.FALSE

    def overlaps(self, other: TrafficMatch) -> TriState:
        if self.source_context != other.source_context:
            return TriState.FALSE
        checks = [
            self._set_overlaps(self.ingress_interfaces, other.ingress_interfaces, self.ingress_unknown, other.ingress_unknown),
            self._set_overlaps(self.egress_interfaces, other.egress_interfaces, self.egress_unknown, other.egress_unknown),
            self.source_space.overlaps(other.source_space),
            self.destination_space.overlaps(other.destination_space),
        ]
        if self.protocol_unknown or other.protocol_unknown:
            checks.append(TriState.UNKNOWN)
        elif self.protocols and other.protocols:
            checks.append(TriState.TRUE if bool(set(self.protocols) & set(other.protocols)) else TriState.FALSE)
        checks.append(self._ports_overlap(self.source_ports, other.source_ports, self.ports_unknown or other.ports_unknown))
        checks.append(self._ports_overlap(self.destination_ports, other.destination_ports, self.ports_unknown or other.ports_unknown))
        if (self.schedule_unknown or other.schedule_unknown
                or self.schedule != other.schedule and self.schedule is not None and other.schedule is not None):
            checks.append(TriState.UNKNOWN)
        if self.address_family != other.address_family:
            checks.append(TriState.UNKNOWN if "unknown" in {self.address_family, other.address_family} else TriState.FALSE)
        for left, right in ((self.icmp_type, other.icmp_type), (self.icmp_code, other.icmp_code)):
            if left is not None and right is not None and left != right:
                checks.append(TriState.FALSE)

        if any(c is TriState.FALSE for c in checks):
            return TriState.FALSE
        if any(c is TriState.UNKNOWN for c in checks):
            return TriState.UNKNOWN
        return TriState.TRUE

    def is_subset_of(self, other: TrafficMatch) -> TriState:
        if self.source_context != other.source_context:
            return TriState.FALSE
        if self.ingress_unknown or other.ingress_unknown or self.egress_unknown or other.egress_unknown:
            return TriState.UNKNOWN
        if other.ingress_interfaces and (not self.ingress_interfaces or not set(self.ingress_interfaces) <= set(other.ingress_interfaces)):
            return TriState.FALSE
        if other.egress_interfaces and (not self.egress_interfaces or not set(self.egress_interfaces) <= set(other.egress_interfaces)):
            return TriState.FALSE
        src_sub = self.source_space.is_subset_of(other.source_space)
        dst_sub = self.destination_space.is_subset_of(other.destination_space)
        if src_sub is TriState.FALSE or dst_sub is TriState.FALSE:
            return TriState.FALSE
        if src_sub is TriState.UNKNOWN or dst_sub is TriState.UNKNOWN:
            return TriState.UNKNOWN
        if self.protocol_unknown or other.protocol_unknown or self.ports_unknown or other.ports_unknown:
            return TriState.UNKNOWN
        if other.protocols and (not self.protocols or not set(self.protocols) <= set(other.protocols)):
            return TriState.FALSE
        if self.address_family != other.address_family:
            return TriState.UNKNOWN if "unknown" in {self.address_family, other.address_family} else TriState.FALSE
        if self.schedule_unknown or other.schedule_unknown:
            return TriState.UNKNOWN
        if other.schedule is not None and self.schedule != other.schedule:
            return TriState.UNKNOWN if self.schedule is not None else TriState.FALSE
        if self.direction != other.direction:
            return TriState.UNKNOWN
        for left, right in ((self.icmp_type, other.icmp_type), (self.icmp_code, other.icmp_code)):
            if right is not None and left != right:
                return TriState.FALSE
        for ours, theirs in ((self.source_ports, other.source_ports), (self.destination_ports, other.destination_ports)):
            if theirs:
                if not ours:
                    return TriState.FALSE
                # Walk the union rather than requiring each interval to fit a single member.
                for port in ours:
                    cursor = port.start
                    for candidate in sorted(theirs, key=lambda value: value.start):
                        if candidate.end < cursor:
                            continue
                        if candidate.start > cursor:
                            break
                        cursor = candidate.end + 1
                        if cursor > port.end:
                            break
                    if cursor <= port.end:
                        return TriState.FALSE
        return TriState.TRUE
