"""Shared contracts and builder for ordered FortiGate reference rules."""

from __future__ import annotations

from dataclasses import dataclass, field as dataclass_field
from typing import Any, Iterable

from ....model.common.scope import FGSourceScope, source_scope
from ....model.common.source_identity import FGSourceIdentity
from ..models import ReferenceKind


@dataclass(frozen=True, slots=True)
class ReferenceOccurrence:
    """One configured reference occurrence, including unresolved names."""

    sequence: int
    source_kind: str
    source_vdom: str | None
    source_name: str
    source_field: str
    reference: str
    allowed_kinds: tuple[ReferenceKind, ...]
    scope: FGSourceScope
    source_identity: FGSourceIdentity | None = None
    source_parent_identity: FGSourceIdentity | None = None
    parent: FGSourceIdentity | None = None
    condition_evidence: tuple[str, ...] = ()
    resolution_options: tuple[tuple[str, str], ...] = ()
    rule_id: str = ""
    report_broken_reference: bool = True
    callback_enabled: bool = True
    special_resolution_status: str | None = None
    source_object: Any = dataclass_field(default=None, repr=False, compare=False)
    source_parent_object: Any = dataclass_field(default=None, repr=False, compare=False)


class ReferenceOccurrenceBuilder:
    """Collect ordered occurrences while keeping source evidence with each rule."""

    policy_interface_like = (
        ReferenceKind.INTERFACE,
        ReferenceKind.ZONE,
        ReferenceKind.SDWAN_ZONE,
        ReferenceKind.IPSEC_PHASE1,
    )
    ipv4_address_like = (
        ReferenceKind.ADDRESS,
        ReferenceKind.ADDRESS_GROUP,
        ReferenceKind.WILDCARD_FQDN,
        ReferenceKind.EXTERNAL_ADDRESS,
    )
    ipv6_address_like = (ReferenceKind.ADDRESS6, ReferenceKind.ADDRESS_GROUP6)
    destination_address_like = (
        *ipv4_address_like,
        ReferenceKind.VIP,
        ReferenceKind.VIP_GROUP,
    )
    service_like = (ReferenceKind.SERVICE, ReferenceKind.SERVICE_GROUP)
    schedule_like = (ReferenceKind.SCHEDULE, ReferenceKind.SCHEDULE_GROUP)

    def __init__(self, config: Any, context: Any, topology_context: Any) -> None:
        self.config = config
        self.context = context
        self.index = context.references
        self.topology_context = topology_context
        self.occurrences: list[ReferenceOccurrence] = []
        self.current_source: object | None = None
        self.current_parent: object | None = None
        self.current_parent_identity: FGSourceIdentity | None = None

    @property
    def next_sequence(self) -> int:
        return len(self.occurrences)

    def set_source(
        self,
        source: object,
        *,
        parent: object | None = None,
        parent_identity: FGSourceIdentity | None = None,
    ) -> None:
        self.current_source = source
        self.current_parent = parent
        self.current_parent_identity = parent_identity

    def add_occurrence(self, occurrence: ReferenceOccurrence) -> None:
        if occurrence.sequence != len(self.occurrences):
            raise ValueError(
                "Reference occurrence sequence must be contiguous and ordered"
            )
        self.occurrences.append(occurrence)

    def check_fields(
        self,
        source: Any,
        *,
        source_kind: str,
        source_name: str,
        rules: Iterable[tuple[str, tuple[ReferenceKind, ...]]],
    ) -> None:
        """Enumerate ordinary named fields in their declared occurrence order."""
        for field_name, kinds in rules:
            values = getattr(source, field_name, None)
            if isinstance(values, str):
                values = (values,)
            self.check(
                source_kind=source_kind,
                vdom=source.vdom,
                source_name=source_name,
                source_field=field_name,
                names=values or (),
                kinds=kinds,
            )

    def check(
        self,
        *,
        source_kind: str,
        vdom: str | None,
        source_name: str,
        source_field: str,
        names: Iterable[str],
        kinds: tuple[ReferenceKind, ...],
        scope: FGSourceScope | None = None,
        parent: FGSourceIdentity | None = None,
        condition_evidence: tuple[str, ...] = (),
        report_broken_reference: bool = True,
        callback_enabled: bool = True,
    ) -> None:
        for name in names:
            if not name:
                continue
            lookup_scope = scope or source_scope("vdom", vdom)
            rule_id = f"{source_kind}.{source_field}"
            self.add_occurrence(
                ReferenceOccurrence(
                    sequence=self.next_sequence,
                    source_kind=source_kind,
                    source_vdom=vdom,
                    source_name=source_name,
                    source_field=source_field,
                    reference=name,
                    allowed_kinds=kinds,
                    scope=lookup_scope,
                    source_identity=self.context.identity_for(self.current_source),
                    source_parent_identity=(
                        self.current_parent_identity
                        or self.context.identity_for(self.current_parent)
                        if self.current_parent is not None
                        else None
                    ),
                    parent=parent,
                    condition_evidence=condition_evidence or (rule_id,),
                    rule_id=rule_id,
                    report_broken_reference=report_broken_reference,
                    callback_enabled=callback_enabled,
                    source_object=self.current_source,
                    source_parent_object=self.current_parent,
                )
            )
