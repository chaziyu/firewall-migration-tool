"""Domain rules for sdwan references."""

from __future__ import annotations

from .common import ReferenceOccurrenceBuilder
from itertools import chain
from ....model.common.scope import source_scope
from ....model.common.source_identity import FGSourceIdentity
from ..models import ReferenceKind
from ..scope import owned_vdom
from .common import ReferenceOccurrence


def enumerate_sdwan_references(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    context = builder.context
    check = builder.check
    topology_context = builder.topology_context
    for source_path, sdwan in chain(
        (("system sdwan", item) for item in config.network.sdwan_settings),
        (
            ("system virtual-wan-link", item)
            for item in config.network.virtual_wan_links
        ),
    ):
        sdwan_index = topology_context.sdwan_index(sdwan)
        settings_identity = FGSourceIdentity(
            source_scope("vdom", sdwan.vdom),
            source_path,
            getattr(sdwan, "source_key", None),
            tuple(getattr(sdwan, "source_parents", ()) or ()),
        )
        builder.set_source(sdwan)
        for member in sdwan.members:
            builder.set_source(member, parent=sdwan, parent_identity=settings_identity)
            source_name = (
                str(member.seq_num) if member.seq_num is not None else "<unknown>"
            )
            if member.interface:
                check(
                    source_kind="sdwan_member",
                    vdom=sdwan.vdom,
                    source_name=source_name,
                    source_field="interface",
                    names=(member.interface,),
                    kinds=(ReferenceKind.INTERFACE,),
                )

            if member.zone:
                check(
                    source_kind="sdwan_member",
                    vdom=sdwan.vdom,
                    source_name=source_name,
                    source_field="zone",
                    names=(member.zone,),
                    kinds=(ReferenceKind.SDWAN_ZONE,),
                )

        for health in sdwan.health_checks:
            builder.set_source(health, parent=sdwan, parent_identity=settings_identity)
            check(
                source_kind="sdwan_health_check",
                vdom=sdwan.vdom,
                source_name=health.name,
                source_field="members",
                names=(str(n) for n in health.members or () if n != 0),
                kinds=(ReferenceKind.SDWAN_MEMBER,),
            )

        for service in sdwan.services:
            builder.set_source(service, parent=sdwan, parent_identity=settings_identity)
            for field, names, kind in (
                (
                    "priority_members",
                    (str(n) for n in service.priority_members or () if n != 0),
                    ReferenceKind.SDWAN_MEMBER,
                ),
                ("priority_zone", service.priority_zone, ReferenceKind.SDWAN_ZONE),
                (
                    "health_check",
                    service.health_check,
                    ReferenceKind.SDWAN_HEALTH_CHECK,
                ),
            ):
                check(
                    source_kind="sdwan_rule",
                    vdom=sdwan.vdom,
                    source_name=str(service.id),
                    source_field=field,
                    names=names,
                    kinds=(kind,),
                )
            for sla in service.sla:
                from ...topology.sdwan import resolve_sdwan_service_sla

                status, _ = resolve_sdwan_service_sla(sdwan, sla, index=sdwan_index)
                builder.add_occurrence(
                    ReferenceOccurrence(
                        sequence=builder.next_sequence,
                        source_kind="sdwan_rule",
                        source_vdom=owned_vdom(sdwan),
                        source_name=str(service.id)
                        if service.id is not None
                        else "<unnamed>",
                        source_field="sla",
                        reference=f"{sla.health_check or '<missing>'} #{sla.id if sla.id is not None else '<missing ID>'}: {status}",
                        allowed_kinds=(ReferenceKind.SDWAN_HEALTH_CHECK_SLA,),
                        scope=source_scope("vdom", sdwan.vdom),
                        source_identity=context.identity_for(service),
                        source_parent_identity=settings_identity,
                        condition_evidence=("sdwan.service_sla.parent_scoped",),
                        rule_id="sdwan_rule.sla",
                        callback_enabled=False,
                        special_resolution_status=status,
                        source_object=service,
                        source_parent_object=sdwan,
                    )
                )
