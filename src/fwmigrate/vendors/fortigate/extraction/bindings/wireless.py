"""Explicit extraction ownership for the wireless domain."""

from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.binding import (
    ExtractionBinding,
    TypedSourceSpec,
)
from fwmigrate.vendors.fortigate.extraction.wireless.controller import (
    extract_wireless_vaps,
    extract_wireless_wtps,
    extract_wtp_profiles,
)
from fwmigrate.vendors.fortigate.extraction.wireless.profiles import (
    extract_wids_profiles,
)

BINDINGS = (
    ExtractionBinding(
        binding_id="wireless.wireless_vaps",
        order=101,
        domain="wireless",
        handler=extract_wireless_vaps,
        projections=(TypedSourceSpec("wireless-controller vap", ("wireless", "wireless_vaps"), inventory_order=336),),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="wireless.wireless_wtps",
        order=102,
        domain="wireless",
        handler=extract_wireless_wtps,
        projections=(
            TypedSourceSpec(
                "wireless-controller wtp", ("wireless", "wireless_wtps"), object_field="wtp_id", inventory_order=337
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="wireless.wtp_profiles",
        order=103,
        domain="wireless",
        handler=extract_wtp_profiles,
        projections=(
            TypedSourceSpec("wireless-controller wtp-profile", ("wireless", "wtp_profiles"), inventory_order=338),
            TypedSourceSpec(
                "wireless-controller wtp-profile platform",
                ("wireless", "wtp_profiles"),
                nested_fields=("platform_config",),
                parent_fields=("name",),
                object_field=None,
                inventory_order=339,
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="wireless.wids_profiles",
        order=104,
        domain="wireless",
        handler=extract_wids_profiles,
        projections=(
            TypedSourceSpec("wireless-controller wids-profile", ("wireless", "wids_profiles"), inventory_order=340),
        ),
        extended=True,
    ),
)
