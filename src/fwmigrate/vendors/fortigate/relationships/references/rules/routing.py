"""Domain rules for routing references."""

from __future__ import annotations

from .common import ReferenceOccurrenceBuilder
from ..models import ReferenceKind


def enumerate_policy_routes(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    check = builder.check
    ipv4_address_like = builder.ipv4_address_like
    ipv6_address_like = builder.ipv6_address_like
    for proute in config.routing.policy_routes:
        builder.set_source(proute)
        rname = str(proute.seq_num) if proute.seq_num is not None else "<unnamed>"
        rkind = "policy_route6" if proute.address_family == "ipv6" else "policy_route"
        addr_kinds = (
            ipv6_address_like if proute.address_family == "ipv6" else ipv4_address_like
        )
        check(
            source_kind=rkind,
            vdom=proute.vdom,
            source_name=rname,
            source_field="input_device",
            names=proute.input_device,
            kinds=(ReferenceKind.INTERFACE,),
        )
        if proute.output_device:
            check(
                source_kind=rkind,
                vdom=proute.vdom,
                source_name=rname,
                source_field="output_device",
                names=(proute.output_device,),
                kinds=(ReferenceKind.INTERFACE, ReferenceKind.IPSEC_PHASE1),
            )
        check(
            source_kind=rkind,
            vdom=proute.vdom,
            source_name=rname,
            source_field="srcaddr",
            names=proute.srcaddr,
            kinds=addr_kinds,
        )
        check(
            source_kind=rkind,
            vdom=proute.vdom,
            source_name=rname,
            source_field="dstaddr",
            names=proute.dstaddr,
            kinds=addr_kinds,
        )


def enumerate_static_routes(builder: ReferenceOccurrenceBuilder) -> None:
    config = builder.config
    check = builder.check
    for route in config.routing.static_routes:
        builder.set_source(route)
        source_name = str(route.seq_num) if route.seq_num is not None else "<unknown>"
        if route.dstaddr:
            check(
                source_kind="static_route6"
                if route.address_family == "ipv6"
                else "static_route",
                vdom=route.vdom,
                source_name=source_name,
                source_field="dstaddr",
                names=(route.dstaddr,),
                kinds=(
                    (ReferenceKind.ADDRESS6, ReferenceKind.ADDRESS_GROUP6)
                    if route.address_family == "ipv6"
                    else (ReferenceKind.ADDRESS, ReferenceKind.ADDRESS_GROUP)
                ),
            )
        if route.device:
            check(
                source_kind="static_route6"
                if route.address_family == "ipv6"
                else "static_route",
                vdom=route.vdom,
                source_name=source_name,
                source_field="device",
                names=(route.device,),
                kinds=(ReferenceKind.INTERFACE, ReferenceKind.IPSEC_PHASE1),
            )
        check(
            source_kind="static_route6"
            if route.address_family == "ipv6"
            else "static_route",
            vdom=route.vdom,
            source_name=source_name,
            source_field="sdwan_zone",
            names=route.sdwan_zone,
            kinds=(ReferenceKind.SDWAN_ZONE,),
        )
