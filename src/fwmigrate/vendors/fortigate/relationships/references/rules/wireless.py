"""Domain rules for wireless references."""

from __future__ import annotations

from .common import ReferenceOccurrenceBuilder
from ..models import ReferenceKind


def enumerate_vaps(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    index = builder.index
    check = builder.check
    for vap in config.wireless.wireless_vaps:
        builder.set_source(vap)
        if index.objects.get(ReferenceKind.RADIUS_SERVER):
            for field in ("radius_server", "radius_mac_auth_server"):
                val = getattr(vap, field, None)
                if val:
                    check(
                        source_kind="wireless_vap",
                        vdom=vap.vdom,
                        source_name=vap.name,
                        source_field=field,
                        names=(val,),
                        kinds=(ReferenceKind.RADIUS_SERVER,),
                    )
        check(
            source_kind="wireless_vap",
            vdom=vap.vdom,
            source_name=vap.name,
            source_field="usergroup",
            names=vap.usergroup,
            kinds=(ReferenceKind.USER_GROUP,),
        )
        check(
            source_kind="wireless_vap",
            vdom=vap.vdom,
            source_name=vap.name,
            source_field="selected_usergroups",
            names=vap.selected_usergroups,
            kinds=(ReferenceKind.USER_GROUP,),
        )
        check(
            source_kind="wireless_vap",
            vdom=vap.vdom,
            source_name=vap.name,
            source_field="address_group",
            names=vap.address_group,
            kinds=(ReferenceKind.ADDRESS, ReferenceKind.ADDRESS_GROUP),
        )


def enumerate_wtps(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    index = builder.index
    check = builder.check
    if index.objects.get(ReferenceKind.WTP_PROFILE):
        for wtp in config.wireless.wireless_wtps:
            builder.set_source(wtp)
            if wtp.wtp_profile:
                check(
                    source_kind="wireless_wtp",
                    vdom=wtp.vdom,
                    source_name=wtp.wtp_id,
                    source_field="wtp_profile",
                    names=(wtp.wtp_profile,),
                    kinds=(ReferenceKind.WTP_PROFILE,),
                )
