"""NAT Overlap, Cross-Section Precedence, and Public IP Ownership Conflict Detection."""

from __future__ import annotations

from dataclasses import dataclass

from ..models import PlannedItem, PlanningStatus, ValidationStatus
from ..semantics.address_space import AddressSpace, TriState
from ..semantics.traffic_match import PortRange


@dataclass(frozen=True, slots=True)
class NATMatchDomain:
    """Normalized ASA NAT rule match & translation predicate."""

    item_id: str
    rule_name: str
    section: str  # "manual" | "object" | "after-auto"
    effective_order: int | None
    source_interface: str | None
    destination_interface: str | None
    real_source: AddressSpace
    mapped_source: AddressSpace
    real_destination: AddressSpace
    mapped_destination: AddressSpace
    protocol: int | None = None
    original_port: PortRange | None = None
    translated_port: PortRange | None = None
    nat_kind: str = ""  # interface_pat | pool_pat | dynamic_nat | static_nat | static_pat | identity | twice_nat | unsupported
    inactive: bool = False
    unidirectional: bool = False
    no_proxy_arp: bool = False
    route_lookup: bool = False


def _iface_overlaps(a: str | None, b: str | None) -> bool:
    if not a or not b or a.lower() == "any" or b.lower() == "any":
        return True
    return a.casefold() == b.casefold()


def _nat_domains_overlap(a: NATMatchDomain, b: NATMatchDomain) -> TriState:
    if a.inactive or b.inactive:
        return TriState.FALSE
    if not _iface_overlaps(a.source_interface, b.source_interface):
        return TriState.FALSE
    if not _iface_overlaps(a.destination_interface, b.destination_interface):
        return TriState.FALSE
    src_ov = a.real_source.overlaps(b.real_source)
    dst_ov = a.real_destination.overlaps(b.real_destination)
    if src_ov is TriState.FALSE or dst_ov is TriState.FALSE:
        return TriState.FALSE
    if src_ov is TriState.UNKNOWN or dst_ov is TriState.UNKNOWN:
        return TriState.UNKNOWN
    if a.protocol is not None and b.protocol is not None and a.protocol != b.protocol:
        return TriState.FALSE
    if a.original_port is not None and b.original_port is not None and not a.original_port.overlaps(b.original_port):
        return TriState.FALSE
    return TriState.TRUE


def detect_nat_conflicts(
    domains: list[NATMatchDomain],
    items_by_id: dict[str, PlannedItem],
) -> tuple[dict[str, list[str]], list[tuple[str, str, str]]]:
    """Detect NAT overlap, blocked-rule shadowing, VIP/IP-pool collisions, and UNKNOWN_OVERLAP.

    Returns (semantic_dependencies_by_item, conflict_records[(item_id, code, reason)]).
    """
    sem_deps: dict[str, list[str]] = {}
    conflicts: list[tuple[str, str, str]] = []

    ordered = sorted(
        domains,
        key=lambda d: (d.effective_order if d.effective_order is not None else 10**9, d.rule_name),
    )

    for idx, later in enumerate(ordered):
        later_item = items_by_id.get(later.item_id)
        if later_item is None or later.inactive:
            continue
        for earlier in ordered[:idx]:
            if earlier.inactive:
                continue
            earlier_item = items_by_id.get(earlier.item_id)
            if earlier_item is None:
                continue

            overlap = _nat_domains_overlap(earlier, later)
            same_public_interface = _iface_overlaps(earlier.destination_interface, later.destination_interface)
            both_static = earlier.nat_kind in {"static_nat", "static_pat"} and later.nat_kind in {"static_nat", "static_pat"}
            pool_and_static = bool({earlier.nat_kind, later.nat_kind} & {"pool_pat", "dynamic_nat"} and {earlier.nat_kind, later.nat_kind} & {"static_nat", "static_pat"})
            public_overlap = same_public_interface and (both_static or pool_and_static) and earlier.mapped_source.overlaps(later.mapped_source) is TriState.TRUE
            if overlap is TriState.FALSE and not public_overlap:
                continue

            # If earlier NAT rule is blocked or unsupported, later overlapping/unknown rule MUST be semantically blocked
            earlier_unhealthy = (
                earlier_item.planning_status is not PlanningStatus.SUPPORTED
                or earlier_item.validation_status in {
                    ValidationStatus.BLOCKED,
                    ValidationStatus.CONFLICT,
                    ValidationStatus.DEPENDENCY_BLOCKED,
                    ValidationStatus.SEMANTIC_BLOCKED,
                }
            )
            if earlier_unhealthy:
                sem_deps.setdefault(later.item_id, []).append(earlier.item_id)
                if overlap is TriState.UNKNOWN:
                    conflicts.append(
                        (
                            later.item_id,
                            "NAT_OVERLAP_UNKNOWN",
                            f"Earlier blocked/unsupported NAT '{earlier.rule_name}' has unknown overlap with '{later.rule_name}'.",
                        )
                    )
                continue

            # Public VIP / Pool overlap checks across active rules
            if same_public_interface and both_static:
                pub_ov = earlier.mapped_source.overlaps(later.mapped_source)
                if pub_ov is TriState.TRUE:
                    # Check protocol/port separation for static PAT
                    same_proto_port = (
                        earlier.protocol is None
                        or later.protocol is None
                        or earlier.protocol == later.protocol
                    ) and (
                        earlier.translated_port is None
                        or later.translated_port is None
                        or earlier.translated_port.overlaps(later.translated_port)
                    )
                    if same_proto_port:
                        conflicts.append(
                            (
                                later.item_id,
                                "NAT_PRECEDENCE_CONFLICT",
                                f"Overlapping public VIP mapping between '{earlier.rule_name}' and '{later.rule_name}'.",
                            )
                        )

            # VIP vs IP Pool public IP conflict
            if same_public_interface and pool_and_static:
                vip_d = earlier if earlier.nat_kind in {"static_nat", "static_pat"} else later
                pool_d = later if vip_d is earlier else earlier
                if vip_d.mapped_source.overlaps(pool_d.mapped_source) is TriState.TRUE:
                    conflicts.append(
                        (
                            later.item_id,
                            "NAT_PRECEDENCE_CONFLICT",
                            f"Public IP overlap between VIP '{vip_d.rule_name}' and IP pool '{pool_d.rule_name}'.",
                        )
                    )

    return sem_deps, conflicts
