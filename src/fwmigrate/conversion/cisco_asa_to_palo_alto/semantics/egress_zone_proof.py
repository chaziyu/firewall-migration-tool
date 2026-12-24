"""Partitioned Interval Egress Zone Proof for PAN-OS 11.1."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

from .address_space import AddressSpace, TriState


class EgressZoneStatus(str, Enum):
    PROVEN_SINGLE = "PROVEN_SINGLE"
    PROVEN_MULTIPLE = "PROVEN_MULTIPLE"
    DEFAULT_ROUTE_PROVEN = "DEFAULT_ROUTE_PROVEN"
    VPN_DEPENDENT = "VPN_DEPENDENT"
    DYNAMIC_ROUTE_UNKNOWN = "DYNAMIC_ROUTE_UNKNOWN"
    UNREACHABLE = "UNREACHABLE"
    AMBIGUOUS = "AMBIGUOUS"


@dataclass(frozen=True, slots=True)
class EgressZoneProof:
    status: EgressZoneStatus
    target_zones: tuple[str, ...]
    target_interfaces: tuple[str, ...] = ()
    matched_routes: tuple[str, ...] = ()
    decision_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "target_zones": list(self.target_zones),
            "target_interfaces": list(self.target_interfaces),
            "matched_routes": list(self.matched_routes),
            "decision_reason": self.decision_reason,
        }


def _partition_intervals(space: AddressSpace, boundaries: list[AddressSpace]) -> list[AddressSpace]:
    if space.is_unknown or space.is_empty:
        return []
    cuts: set[int] = set()
    for lo, hi in space.intervals:
        cuts.add(lo)
        cuts.add(hi + 1)
    for b in boundaries:
        if not b.is_unknown and not b.is_empty and b.family == space.family:
            for blo, bhi in b.intervals:
                cuts.add(blo)
                cuts.add(bhi + 1)
    sorted_cuts = sorted(cuts)
    out = []
    for idx in range(len(sorted_cuts) - 1):
        a, b_next = sorted_cuts[idx], sorted_cuts[idx + 1] - 1
        if a <= b_next:
            inter = space.intersection(AddressSpace(space.family, ((a, b_next),)))
            if not inter.is_empty and not inter.is_unknown:
                out.append(inter)
    return out


def prove_egress_zones(
    *,
    destination_space: AddressSpace,
    address_family: str,
    topology: Any,
    routes: Any,
    vpn_spaces: tuple[tuple[str, str, AddressSpace, str], ...] = (),  # (zone, iface, remote_space, vpn_name)
    allow_default_route: bool = False,
    explicit_override: tuple[str, ...] = (),
) -> EgressZoneProof:
    if explicit_override:
        return EgressZoneProof(
            status=EgressZoneStatus.PROVEN_SINGLE if len(explicit_override) == 1 else EgressZoneStatus.PROVEN_MULTIPLE,
            target_zones=explicit_override,
            decision_reason=f"Operator egress zone override: {', '.join(explicit_override)}",
        )

    if routes.has_dynamic_routing:
        return EgressZoneProof(
            status=EgressZoneStatus.DYNAMIC_ROUTE_UNKNOWN,
            target_zones=(),
            decision_reason="Dynamic routing prevents static PAN-OS egress zone proof.",
        )

    if destination_space.is_unknown:
        return EgressZoneProof(
            status=EgressZoneStatus.AMBIGUOUS,
            target_zones=(),
            decision_reason=destination_space.reason or "Unknown destination address space.",
        )

    fam = "ipv6" if address_family == "ipv6" else "ipv4"
    candidates: list[tuple[int, int, str, str, AddressSpace, str, bool]] = []

    for b in topology.bindings_by_nameif.values():
        if b.connected_network is not None and b.connected_network.family == fam:
            cidrs = b.connected_network.to_cidrs()
            plen = int(cidrs[0].split("/")[1]) if cidrs else 32
            candidates.append((plen, 0, b.target_zone, b.target_interface, b.connected_network, f"connected:{b.target_interface}", False))

    for r in routes.entries:
        if r.address_family != fam:
            continue
        if r.is_blocked or not r.target_zone or r.destination.is_unknown:
            if r.destination.overlaps(destination_space) is not TriState.FALSE:
                return EgressZoneProof(
                    status=EgressZoneStatus.AMBIGUOUS,
                    target_zones=(),
                    matched_routes=(r.item_id,),
                    decision_reason=f"Blocked route '{r.item_id}' overlaps destination.",
                )
            continue
        candidates.append((r.prefix_len, r.distance, r.target_zone, r.target_interface or "", r.destination, f"static:{r.item_id}", False))

    for zname, iface, vsp, vlabel in vpn_spaces:
        if vsp.family == fam and not vsp.is_unknown:
            cidrs = vsp.to_cidrs()
            plen = int(cidrs[0].split("/")[1]) if cidrs else 32
            candidates.append((plen, 1, zname, iface, vsp, f"vpn:{vlabel}", True))

    pieces = _partition_intervals(destination_space, [c[4] for c in candidates])
    if not pieces:
        return EgressZoneProof(EgressZoneStatus.UNREACHABLE, (), decision_reason="Empty destination space.")

    zones_acc: list[str] = []
    ifaces_acc: list[str] = []
    routes_acc: list[str] = []
    used_default = False
    used_vpn = False

    for piece in pieces:
        matching = [c for c in candidates if c[4].overlaps(piece) is TriState.TRUE]
        if not matching:
            return EgressZoneProof(EgressZoneStatus.UNREACHABLE, (), decision_reason=f"No route covers {piece.to_cidrs()}.")
        best_plen = max(c[0] for c in matching)
        most_spec = [c for c in matching if c[0] == best_plen]
        best_dist = min(c[1] for c in most_spec)
        winning = [c for c in most_spec if c[1] == best_dist]
        if best_plen == 0:
            used_default = True
            if not allow_default_route:
                return EgressZoneProof(
                    EgressZoneStatus.AMBIGUOUS,
                    (),
                    matched_routes=tuple(c[5] for c in winning),
                    decision_reason=f"Destination {piece.to_cidrs()} relies on default route 0.0.0.0/0 without allow_default_route_egress.",
                )
        for c in winning:
            zones_acc.append(c[2])
            if c[3]:
                ifaces_acc.append(c[3])
            routes_acc.append(c[5])
            if c[6]:
                used_vpn = True

    uz = tuple(dict.fromkeys(zones_acc))
    status = (
        EgressZoneStatus.VPN_DEPENDENT
        if used_vpn
        else EgressZoneStatus.DEFAULT_ROUTE_PROVEN
        if used_default and len(uz) == 1
        else EgressZoneStatus.PROVEN_SINGLE
        if len(uz) == 1
        else EgressZoneStatus.PROVEN_MULTIPLE
    )
    return EgressZoneProof(
        status=status,
        target_zones=uz,
        target_interfaces=tuple(dict.fromkeys(ifaces_acc)),
        matched_routes=tuple(dict.fromkeys(routes_acc)),
        decision_reason=f"Proven across {len(pieces)} partition(s) -> {', '.join(uz)}",
    )
