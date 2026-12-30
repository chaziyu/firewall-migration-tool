"""Domain rules for automation references."""

from __future__ import annotations

from .common import ReferenceOccurrenceBuilder
from ..models import ReferenceKind
from ..scope import reference_scope_for


def enumerate_stitch_references(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    check = builder.check
    for stitch in config.automation.automation_stitches:
        builder.set_source(stitch)
        scope = reference_scope_for(stitch)
        vdom = (
            scope.vdom
            if scope.kind == "vdom"
            else "global"
            if scope.kind == "global"
            else None
        )
        if stitch.trigger:
            check(
                source_kind="automation_stitch",
                vdom=vdom,
                source_name=stitch.name,
                source_field="trigger",
                names=(stitch.trigger,),
                kinds=(ReferenceKind.AUTOMATION_TRIGGER,),
                scope=scope,
            )
        for action in stitch.actions:
            builder.set_source(action, parent=stitch)
            if action.action:
                check(
                    source_kind="automation_stitch",
                    vdom=vdom,
                    source_name=stitch.name,
                    source_field="action",
                    names=(action.action,),
                    kinds=(ReferenceKind.AUTOMATION_ACTION,),
                    scope=scope,
                )
