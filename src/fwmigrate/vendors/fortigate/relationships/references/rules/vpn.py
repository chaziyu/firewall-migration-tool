"""Domain rules for vpn references."""

from __future__ import annotations

from .common import ReferenceOccurrenceBuilder
from ..models import ReferenceKind


def enumerate_ipsec_tunnels(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    check = builder.check
    for phase1 in config.vpn.ipsec_phase1:
        builder.set_source(phase1)
        for field, kinds in (
            ("authusrgrp", (ReferenceKind.USER_GROUP,)),
            (
                "ipv4_split_include",
                (ReferenceKind.ADDRESS, ReferenceKind.ADDRESS_GROUP),
            ),
            (
                "ipv4_split_exclude",
                (ReferenceKind.ADDRESS, ReferenceKind.ADDRESS_GROUP),
            ),
        ):
            target = getattr(phase1, field)
            if target:
                check(
                    source_kind="ipsec_phase1",
                    vdom=phase1.vdom,
                    source_name=phase1.name,
                    source_field=field,
                    names=(target,),
                    kinds=kinds,
                )
        if not phase1.interface:
            continue

        check(
            source_kind="ipsec_phase1",
            vdom=phase1.vdom,
            source_name=phase1.name,
            source_field="interface",
            names=(phase1.interface,),
            kinds=(ReferenceKind.INTERFACE,),
        )

    for phase2 in config.vpn.ipsec_phase2:
        builder.set_source(phase2)
        if not phase2.phase1name:
            continue

        check(
            source_kind="ipsec_phase2",
            vdom=phase2.vdom,
            source_name=phase2.name,
            source_field="phase1name",
            names=(phase2.phase1name,),
            kinds=(ReferenceKind.IPSEC_PHASE1,),
        )


def enumerate_ipsec_policy_phase2(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    check = builder.check
    for phase2 in config.vpn.ipsec_policy_phase2:
        builder.set_source(phase2)
        if phase2.phase1name:
            check(
                source_kind="ipsec_policy_phase2",
                vdom=phase2.vdom,
                source_name=phase2.name,
                source_field="phase1name",
                names=(phase2.phase1name,),
                kinds=(ReferenceKind.IPSEC_POLICY_PHASE1,),
            )
