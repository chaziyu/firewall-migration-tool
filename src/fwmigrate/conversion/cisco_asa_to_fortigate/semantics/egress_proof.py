"""Partitioned Interval Egress Interface Proof for Cisco ASA -> FortiGate."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

from ..semantics.address_space import AddressSpace, TriState
from ..planning.routes import RoutePlanResult
from ..planning.topology import TopologyPlanResult


class EgressProofStatus(str, Enum):
    PROVEN_SINGLE = "PROVEN_SINGLE"
    PROVEN_MULTIPLE = "PROVEN_MULTIPLE"
    DEFAULT_ROUTE_PROVEN = "DEFAULT_ROUTE_PROVEN"
    NAT_DEPENDENT = "NAT_DEPENDENT"
    VPN_DEPENDENT = "VPN_DEPENDENT"
    DYNAMIC_ROUTE_UNKNOWN = "DYNAMIC_ROUTE_UNKNOWN"
    UNREACHABLE = "UNREACHABLE"
    AMBIGUOUS = "AMBIGUOUS"


@dataclass(frozen=True, slots=True)
class EgressPartitionResult:
    partition_cidrs: tuple[str, ...]
    egress_interfaces: tuple[str, ...]
    status: EgressProofStatus
    matched_routes: tuple[str, ...] = ()
    matched_vpn_tunnels: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class EgressProof:
    status: EgressProofStatus
    target_egress_interfaces: tuple[str, ...]
    partitions: tuple[EgressPartitionResult, ...] = ()
    matched_routes: tuple[str, ...] = ()
    matched_nat_rules: tuple[str, ...] = ()
    matched_vpn_topologies: tuple[str, ...] = ()
    decision_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "target_egress_interfaces": list(self.target_egress_interfaces),
            "matched_routes": list(self.matched_routes),
            "matched_nat_rules": list(self.matched_nat_rules),
            "matched_vpn_topologies": list(self.matched_vpn_topologies),
            "decision_reason": self.decision_reason,
            "partitions": [
                {
                    "cidrs": list(p.partition_cidrs),
                    "egress_interfaces": list(p.egress_interfaces),
                    "status": p.status.value,
                }
                for p in self.partitions
            ],
        }


def _partition_intervals(space: AddressSpace, boundaries: list[AddressSpace]) -> list[AddressSpace]:
    """Partition `space` into disjoint sub-spaces split by boundary intervals (never enumerating IPs)."""
    if space.is_unknown or space.is_empty:
        return []
    cuts: set[int] = set()
    for lo, hi in space.intervals:
        cuts.add(lo)
        cuts.add(hi + 1)
    for b in boundaries:
        if b.is_unknown or b.is_empty or b.family != space.family:
            continue
        for blo, bhi in b.intervals:
            cuts.add(blo)
            cuts.add(bhi + 1)
    sorted_cuts = sorted(cuts)
    pieces: list[AddressSpace] = []
    for idx in range(len(sorted_cuts) - 1):
        a, b_next = sorted_cuts[idx], sorted_cuts[idx + 1] - 1
        if a > b_next:
            continue
        cand = AddressSpace(space.family, ((a, b_next),))
        inter = space.intersection(cand)
        if not inter.is_empty and not inter.is_unknown:
            pieces.append(inter)
    return pieces


def prove_egress(
    *,
    destination_space: AddressSpace,
    address_family: str,
    topology: TopologyPlanResult,
    routes: RoutePlanResult,
    vpn_spaces: tuple[tuple[str, AddressSpace, str], ...] = (),  # (tunnel_iface, remote_space, vpn_name)
    nat_divert_info: tuple[tuple[str, AddressSpace, str], ...] = (),  # (nat_name, dst_space, kind)
    allow_default_route: bool = False,
    explicit_override: tuple[str, ...] = (),
) -> EgressProof:
    """Prove effective egress interface(s) across every partitioned sub-range of destination_space."""
    if explicit_override:
        return EgressProof(
            status=EgressProofStatus.PROVEN_SINGLE if len(explicit_override) == 1 else EgressProofStatus.PROVEN_MULTIPLE,
            target_egress_interfaces=explicit_override,
            decision_reason=f"Operator-approved rule-level egress override: {', '.join(explicit_override)}",
        )

    if routes.has_dynamic_routing:
        return EgressProof(
            status=EgressProofStatus.DYNAMIC_ROUTE_UNKNOWN,
            target_egress_interfaces=(),
            decision_reason=f"Dynamic routing ({', '.join(routes.dynamic_routing_protocols)}) prevents static egress proof.",
        )

    if destination_space.is_unknown:
        return EgressProof(
            status=EgressProofStatus.AMBIGUOUS,
            target_egress_interfaces=(),
            decision_reason=destination_space.reason or "Destination address space is unknown (e.g., FQDN or unresolved object).",
        )

    fam = "ipv6" if address_family == "ipv6" else "ipv4"
    # Collect connected routes and static routes
    candidates: list[tuple[int, int, str, AddressSpace, str, bool]] = []  # (prefix_len, distance, target_if, space, label, is_vpn)

    for binding in topology.bindings_by_nameif.values():
        if binding.connected_network is not None and binding.connected_network.family == fam:
            cidrs = binding.connected_network.to_cidrs()
            plen = int(cidrs[0].split("/")[1]) if cidrs else 32
            candidates.append((plen, 0, binding.target_policy_interface, binding.connected_network, f"connected:{binding.target_interface}", False))

    for r in routes.entries:
        if r.address_family != fam:
            continue
        if r.is_blocked or not r.target_policy_interface or r.destination.is_unknown:
            # Blocked route overlapping destination causes ambiguity
            if r.destination.overlaps(destination_space) is not TriState.FALSE:
                return EgressProof(
                    status=EgressProofStatus.AMBIGUOUS,
                    target_egress_interfaces=(),
                    matched_routes=(r.item_id,),
                    decision_reason=f"Blocked or unmapped route '{r.item_id}' overlaps traffic destination.",
                )
            continue
        candidates.append((r.prefix_len, r.distance, r.target_policy_interface, r.destination, f"static:{r.item_id}", r.is_tunnel_route))

    for tun_if, vpn_sp, vpn_name in vpn_spaces:
        if vpn_sp.family == fam and not vpn_sp.is_unknown:
            cidrs = vpn_sp.to_cidrs()
            plen = int(cidrs[0].split("/")[1]) if cidrs else (128 if fam == "ipv6" else 32)
            candidates.append((plen, 1, tun_if, vpn_sp, f"vpn:{vpn_name}", True))

    # Check NAT divert impact
    nat_hits = [n_name for n_name, n_sp, _ in nat_divert_info if n_sp.overlaps(destination_space) is not TriState.FALSE]
    if nat_hits:
        return EgressProof(
            status=EgressProofStatus.NAT_DEPENDENT,
            target_egress_interfaces=(),
            matched_nat_rules=tuple(nat_hits),
            decision_reason=f"Destination overlaps NAT rule(s) requiring post-NAT reconciliation: {', '.join(nat_hits)}",
        )

    boundaries = [c[3] for c in candidates]
    pieces = _partition_intervals(destination_space, boundaries)
    if not pieces:
        return EgressProof(
            status=EgressProofStatus.UNREACHABLE,
            target_egress_interfaces=(),
            decision_reason="Destination address space is empty.",
        )

    part_results: list[EgressPartitionResult] = []
    all_ifaces: list[str] = []
    matched_routes_all: list[str] = []
    matched_vpn_all: list[str] = []
    used_default = False

    for piece in pieces:
        matching = [c for c in candidates if c[3].overlaps(piece) is TriState.TRUE]
        if not matching:
            return EgressProof(
                status=EgressProofStatus.UNREACHABLE,
                target_egress_interfaces=(),
                decision_reason=f"No route covers destination partition {piece.to_cidrs()}.",
            )
        best_plen = max(c[0] for c in matching)
        most_specific = [c for c in matching if c[0] == best_plen]
        best_dist = min(c[1] for c in most_specific)
        winning = [c for c in most_specific if c[1] == best_dist]
        ifaces = tuple(dict.fromkeys(c[2] for c in winning))
        if best_plen == 0:
            used_default = True
        if best_plen == 0 and not allow_default_route:
            return EgressProof(
                status=EgressProofStatus.AMBIGUOUS,
                target_egress_interfaces=(),
                matched_routes=tuple(c[4] for c in winning),
                decision_reason=f"Destination partition {piece.to_cidrs()} relies on default route 0.0.0.0/0 without explicit allow_default_route_egress confirmation.",
            )
        p_status = (
            EgressProofStatus.VPN_DEPENDENT
            if any(c[5] for c in winning)
            else EgressProofStatus.DEFAULT_ROUTE_PROVEN
            if best_plen == 0
            else EgressProofStatus.PROVEN_SINGLE
            if len(ifaces) == 1
            else EgressProofStatus.PROVEN_MULTIPLE
        )
        part_results.append(
            EgressPartitionResult(
                partition_cidrs=piece.to_cidrs(),
                egress_interfaces=ifaces,
                status=p_status,
                matched_routes=tuple(c[4] for c in winning if not c[5]),
                matched_vpn_tunnels=tuple(c[4] for c in winning if c[5]),
            )
        )
        all_ifaces.extend(ifaces)
        matched_routes_all.extend(c[4] for c in winning if not c[5])
        matched_vpn_all.extend(c[4] for c in winning if c[5])

    unique_ifaces = tuple(dict.fromkeys(all_ifaces))
    if matched_vpn_all and len(unique_ifaces) > 1:
        # Mixed VPN + non-VPN or multiple tunnels across partitions -> needs split or explicit reconciliation
        final_status = EgressProofStatus.VPN_DEPENDENT
    elif used_default and len(unique_ifaces) == 1:
        final_status = EgressProofStatus.DEFAULT_ROUTE_PROVEN
    elif len(unique_ifaces) == 1:
        final_status = EgressProofStatus.PROVEN_SINGLE
    else:
        final_status = EgressProofStatus.PROVEN_MULTIPLE

    return EgressProof(
        status=final_status,
        target_egress_interfaces=unique_ifaces,
        partitions=tuple(part_results),
        matched_routes=tuple(dict.fromkeys(matched_routes_all)),
        matched_vpn_topologies=tuple(dict.fromkeys(matched_vpn_all)),
        decision_reason=f"Proven across {len(part_results)} partition(s) -> {', '.join(unique_ifaces)}",
    )
