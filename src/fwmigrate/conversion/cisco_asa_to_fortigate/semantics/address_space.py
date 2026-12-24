"""Exact interval-based IPv4/IPv6 AddressSpace algebra with tri-state Unknown support."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network

from fwmigrate.native_runtime import load_extension

_ip_native = load_extension("fwmigrate.analysis.objects._ip_native")


class TriState(str, Enum):
    FALSE = "false"
    TRUE = "true"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class AddressSpace:
    """Normalized union of disjoint closed integer intervals for IPv4 or IPv6."""

    family: str  # "ipv4" | "ipv6" | "any" | "unknown"
    intervals: tuple[tuple[int, int], ...] = ()
    is_unknown: bool = False
    reason: str | None = None

    @classmethod
    def unknown(cls, family: str = "unknown", reason: str = "Unresolved address space") -> AddressSpace:
        return cls(family=family, intervals=(), is_unknown=True, reason=reason)

    @classmethod
    def empty(cls, family: str = "ipv4") -> AddressSpace:
        return cls(family=family, intervals=(), is_unknown=False)

    @classmethod
    def any_v4(cls) -> AddressSpace:
        return cls(family="ipv4", intervals=((0, (1 << 32) - 1),))

    @classmethod
    def any_v6(cls) -> AddressSpace:
        return cls(family="ipv6", intervals=((0, (1 << 128) - 1),))

    @classmethod
    def from_cidr(cls, cidr: str) -> AddressSpace:
        net = ip_network(cidr.strip(), strict=False)
        family = "ipv4" if net.version == 4 else "ipv6"
        return cls(family=family, intervals=((int(net.network_address), int(net.broadcast_address)),))

    @classmethod
    def from_host(cls, host: str) -> AddressSpace:
        addr = ip_address(host.strip())
        family = "ipv4" if addr.version == 4 else "ipv6"
        val = int(addr)
        return cls(family=family, intervals=((val, val),))

    @classmethod
    def from_range(cls, start: str, end: str) -> AddressSpace:
        a = ip_address(start.strip())
        b = ip_address(end.strip())
        if a.version != b.version or int(a) > int(b):
            raise ValueError(f"Invalid IP range {start}-{end}")
        family = "ipv4" if a.version == 4 else "ipv6"
        return cls(family=family, intervals=((int(a), int(b)),))

    @property
    def is_empty(self) -> bool:
        return not self.is_unknown and not self.intervals

    @staticmethod
    def _normalize(intervals: list[tuple[int, int]]) -> tuple[tuple[int, int], ...]:
        if not intervals:
            return ()
        sorted_ivs = sorted(intervals)
        merged: list[tuple[int, int]] = [sorted_ivs[0]]
        for start, end in sorted_ivs[1:]:
            prev_s, prev_e = merged[-1]
            if start <= prev_e + 1:
                merged[-1] = (prev_s, max(prev_e, end))
            else:
                merged.append((start, end))
        return tuple(merged)

    def union(self, other: AddressSpace) -> AddressSpace:
        if self.is_unknown or other.is_unknown:
            return AddressSpace.unknown(
                self.family if self.family == other.family else "unknown",
                self.reason or other.reason or "Unknown operand in union",
            )
        if self.is_empty:
            return other
        if other.is_empty:
            return self
        if self.family != other.family:
            return AddressSpace.unknown("unknown", "Mixed IPv4/IPv6 union")
        if _ip_native is not None and self.family == "ipv4":
            return AddressSpace(self.family, _ip_native.merge_intervals_u64((*self.intervals, *other.intervals)))
        return AddressSpace(self.family, self._normalize([*self.intervals, *other.intervals]))

    def intersection(self, other: AddressSpace) -> AddressSpace:
        if self.is_unknown or other.is_unknown:
            return AddressSpace.unknown(
                self.family if self.family == other.family else "unknown",
                self.reason or other.reason or "Unknown operand in intersection",
            )
        if self.is_empty or other.is_empty:
            return AddressSpace.empty(self.family)
        if self.family != other.family:
            return AddressSpace.empty(self.family)
        if _ip_native is not None and self.family == "ipv4":
            return AddressSpace(self.family, _ip_native.intersect_intervals_u64(self.intervals, other.intervals))
        out: list[tuple[int, int]] = []
        i = j = 0
        while i < len(self.intervals) and j < len(other.intervals):
            s1, e1 = self.intervals[i]
            s2, e2 = other.intervals[j]
            lo, hi = max(s1, s2), min(e1, e2)
            if lo <= hi:
                out.append((lo, hi))
            if e1 < e2:
                i += 1
            else:
                j += 1
        return AddressSpace(self.family, tuple(out))

    def difference(self, other: AddressSpace) -> AddressSpace:
        if self.is_unknown or other.is_unknown:
            return AddressSpace.unknown(self.family, self.reason or other.reason or "Unknown operand in difference")
        if self.is_empty or other.is_empty or self.family != other.family:
            return self
        if _ip_native is not None and self.family == "ipv4":
            return AddressSpace(self.family, _ip_native.difference_intervals_u64(self.intervals, other.intervals))
        out: list[tuple[int, int]] = []
        for s1, e1 in self.intervals:
            cur = s1
            for s2, e2 in other.intervals:
                if e2 < cur:
                    continue
                if s2 > e1:
                    break
                if s2 > cur:
                    out.append((cur, min(e1, s2 - 1)))
                cur = max(cur, e2 + 1)
                if cur > e1:
                    break
            if cur <= e1:
                out.append((cur, e1))
        return AddressSpace(self.family, tuple(out))

    def overlaps(self, other: AddressSpace) -> TriState:
        if self.is_unknown or other.is_unknown:
            return TriState.UNKNOWN
        if self.is_empty or other.is_empty or self.family != other.family:
            return TriState.FALSE
        if _ip_native is not None and self.family == "ipv4":
            return TriState.TRUE if _ip_native.intervals_overlap_u64(self.intervals, other.intervals) else TriState.FALSE
        inter = self.intersection(other)
        if inter.is_unknown:
            return TriState.UNKNOWN
        return TriState.TRUE if not inter.is_empty else TriState.FALSE

    def is_subset_of(self, other: AddressSpace) -> TriState:
        diff = self.difference(other)
        if diff.is_unknown:
            return TriState.UNKNOWN
        return TriState.TRUE if diff.is_empty else TriState.FALSE

    def contains_ip(self, ip_str: str) -> TriState:
        if self.is_unknown:
            return TriState.UNKNOWN
        try:
            addr = ip_address(ip_str.strip())
        except ValueError:
            return TriState.UNKNOWN
        fam = "ipv4" if addr.version == 4 else "ipv6"
        if fam != self.family:
            return TriState.FALSE
        val = int(addr)
        return TriState.TRUE if any(s <= val <= e for s, e in self.intervals) else TriState.FALSE

    def to_cidrs(self) -> tuple[str, ...]:
        if self.is_unknown or self.family not in {"ipv4", "ipv6"}:
            return ()
        from ipaddress import summarize_address_range

        cls = IPv4Address if self.family == "ipv4" else IPv6Address
        cidrs: list[str] = []
        for s, e in self.intervals:
            for net in summarize_address_range(cls(s), cls(e)):
                cidrs.append(str(net))
        return tuple(cidrs)
