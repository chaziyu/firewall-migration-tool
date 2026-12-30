"""Domain rules for system references."""

from __future__ import annotations

from .common import ReferenceOccurrenceBuilder
from ..models import ReferenceKind


def enumerate_sniffers(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    check = builder.check
    for sniffer in config.system.on_demand_sniffers:
        builder.set_source(sniffer)
        if sniffer.interface:
            check(
                source_kind="on_demand_sniffer",
                vdom=sniffer.vdom,
                source_name=sniffer.name,
                source_field="interface",
                names=(sniffer.interface,),
                kinds=(ReferenceKind.INTERFACE,),
            )


def enumerate_administrators(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    check = builder.check
    schedule_like = builder.schedule_like
    for administrator in config.system.administrators:
        builder.set_source(administrator)
        if administrator.accprofile:
            check(
                source_kind="administrator",
                vdom="root",
                source_name=administrator.name,
                source_field="accprofile",
                names=(administrator.accprofile,),
                kinds=(ReferenceKind.ADMIN_PROFILE,),
            )
        if administrator.schedule:
            check(
                source_kind="administrator",
                vdom="root",
                source_name=administrator.name,
                source_field="schedule",
                names=(administrator.schedule,),
                kinds=schedule_like,
            )
