"""PAN-OS NAT Overlap Detection and Pre-NAT/Post-NAT Translation Index."""

from __future__ import annotations

from dataclasses import dataclass

from ..models import PlannedItem, PlanningStatus, ValidationStatus
from .address_space import AddressSpace, TriState
from .traffic_match import PortRange


@dataclass(frozen=True, slots=True)
class TranslationIndexEntry:
    """Complete Traffic Match Domain entry for Pre-NAT Address / Post-NAT Zone reconciliation."""

    item_id: str
    rule_name: str
    nat_kind: str  # static_source | destination_translation | static_pat | dynamic_ip_and_port | dynamic_ip | no_nat | unsupported
    nat_rule_order: int
    original_source: AddressSpace
    original_destination: AddressSpace
    translated_source: AddressSpace
    translated_destination: AddressSpace
    original_service_proto: int | None
    original_service_port: PortRange | None
    translated_service_proto: int | None
    translated_service_port: PortRange | None
    ingress_zone: str
    pre_nat_destination_zone: str
    post_nat_destination_zone: str
    direction: str  # "inbound_dnat" | "outbound_snat" | "identity"
    inactive: bool = False
    is_blocked: bool = False


def detect_pan_nat_conflicts(
    entries: list[TranslationIndexEntry],
    items_by_id: dict[str, PlannedItem],
) -> tuple[dict[str, list[str]], list[tuple[str, str, str]]]:
    sem_deps: dict[str, list[str]] = {}
    conflicts: list[tuple[str, str, str]] = []
    ordered = sorted(entries, key=lambda e: (e.nat_rule_order, e.rule_name))

    for idx, later in enumerate(ordered):
        if later.inactive or later.item_id not in items_by_id:
            continue
        for earlier in ordered[:idx]:
            if earlier.inactive or earlier.item_id not in items_by_id:
                continue
            e_item = items_by_id[earlier.item_id]
            if earlier.ingress_zone != later.ingress_zone and "any" not in {earlier.ingress_zone, later.ingress_zone}:
                continue
            if earlier.pre_nat_destination_zone != later.pre_nat_destination_zone and "any" not in {earlier.pre_nat_destination_zone, later.pre_nat_destination_zone}:
                continue
            if (earlier.original_service_proto is not None and later.original_service_proto is not None
                    and earlier.original_service_proto != later.original_service_proto):
                continue
            if (earlier.original_service_port is not None and later.original_service_port is not None
                    and not earlier.original_service_port.overlaps(later.original_service_port)):
                continue
            src_ov = earlier.original_source.overlaps(later.original_source)
            dst_ov = earlier.original_destination.overlaps(later.original_destination)
            if src_ov is TriState.FALSE or dst_ov is TriState.FALSE:
                continue

            e_unhealthy = (
                e_item.planning_status is not PlanningStatus.SUPPORTED
                or e_item.validation_status in {
                    ValidationStatus.BLOCKED,
                    ValidationStatus.CONFLICT,
                    ValidationStatus.DEPENDENCY_BLOCKED,
                    ValidationStatus.SEMANTIC_BLOCKED,
                }
            )
            if e_unhealthy:
                sem_deps.setdefault(later.item_id, []).append(earlier.item_id)
                if src_ov is TriState.UNKNOWN or dst_ov is TriState.UNKNOWN:
                    conflicts.append((later.item_id, "NAT_OVERLAP_UNKNOWN", f"Earlier blocked NAT '{earlier.rule_name}' has unknown overlap with '{later.rule_name}'."))

    return sem_deps, conflicts
