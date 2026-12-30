"""Address, network group, override, and address-pool extractors for Cisco FMC."""

from __future__ import annotations

from ....model import (
    CiscoFTDAddressPool,
    CiscoFTDNetworkAddress,
    CiscoFTDNetworkAddressOverride,
    CiscoFTDNetworkGroup,
)
from .context_imports import FMCParsingContext, object_ownership_fields, override_metadata, ref_field, refs_field


def _network_address(
    ctx: FMCParsingContext, item: dict, index: int, *, source_path: str
) -> CiscoFTDNetworkAddress:
    fields = {
        "address_type": ("type",),
        "value": ("value",),
        "description": ("description",),
        "fqdn_lookup_type": ("lookupType", "fqdnLookupType", "dnsResolutionType"),
        "address_family": ("addressFamily",),
        "wildcard_mask": ("wildcardMask", "mask"),
    }
    values = {
        target: item[source]
        for target, spellings in fields.items()
        if (source := next((key for key in spellings if key in item), None)) is not None
    }
    values.update(object_ownership_fields(ctx, item))
    values["override_metadata"] = override_metadata(item)
    values["explicit_fields"] = [
        target for target, spellings in fields.items() if any(key in item for key in spellings)
    ]
    if values["override_metadata"] is not None:
        values["explicit_fields"].append("override_metadata")
    return ctx.record(item, index, CiscoFTDNetworkAddress, source_path=source_path, **values)


def _network_group(ctx: FMCParsingContext, item: dict, index: int) -> CiscoFTDNetworkGroup:
    values = {
        "members": refs_field(item, "objects", "members"),
        "literal_members": refs_field(item, "literals"),
        "description": item.get("description"),
        **object_ownership_fields(ctx, item),
        "override_metadata": override_metadata(item),
        "explicit_fields": [
            field
            for field, keys in (
                ("members", ("objects", "members")),
                ("literal_members", ("literals",)),
                ("description", ("description",)),
            )
            if any(key in item for key in keys)
        ],
    }
    if values["override_metadata"] is not None:
        values["explicit_fields"].append("override_metadata")
    return ctx.record(item, index, CiscoFTDNetworkGroup, source_path="objects/networkgroups", **values)


def _override_scope(target_ref) -> str | None:
    if target_ref is None or not target_ref.source_type:
        return None
    kind = target_ref.source_type.casefold()
    if kind == "domain":
        return "domain"
    if kind in {"device", "devicehapair", "devicecluster", "ftddevice"} or "device" in kind:
        return "device"
    return None


def extract_addresses(ctx: FMCParsingContext) -> dict[str, list]:
    objects = ctx.objects
    # Newer FMC bundles use networkaddresses; older exports split hosts/networks/ranges.
    if objects.get("networkaddresses"):
        objects["hosts"] = objects["networks"] = objects["ranges"] = []
    network_groups = [
        _network_group(ctx, item, index)
        for index, item in enumerate(objects.get("networkgroups", []), 1)
    ]
    if objects.get("networkaddresses"):
        network_address_items = [
            (item, "objects/networkaddresses") for item in objects["networkaddresses"]
        ]
    else:
        network_address_items = [
            (item, f"objects/{collection}")
            for collection in ("hosts", "networks", "ranges", "fqdnobjects", "wildcardobjects")
            for item in objects.get(collection, [])
        ]
    network_addresses = [
        _network_address(ctx, item, index, source_path=source_path)
        for index, (item, source_path) in enumerate(network_address_items, 1)
    ]
    network_address_overrides = []
    for index, item in enumerate(objects.get("network_address_overrides", []), 1):
        overrides_block = item.get("overrides") if isinstance(item.get("overrides"), dict) else {}
        target_ref = ref_field(overrides_block, "target")
        ownership = object_ownership_fields(ctx, item)
        network_address_overrides.append(
            ctx.record(
                item,
                index,
                CiscoFTDNetworkAddressOverride,
                source_path="objects/network_address_overrides",
                parent=ref_field(overrides_block, "parent"),
                target=target_ref,
                override_scope=_override_scope(target_ref),
                address_type=item.get("type"),
                value=item.get("value"),
                overridable=item.get("overridable"),
                owner_domain_id=ownership["owner_domain_id"],
                owner_domain_name=ownership["owner_domain_name"],
                explicit_fields=[
                    field
                    for field, key in (("parent", "parent"), ("target", "target"))
                    if key in overrides_block
                ]
                + [
                    field
                    for field, key in (("address_type", "type"), ("value", "value"), ("overridable", "overridable"))
                    if key in item
                ],
                source_attributes={
                    "target_id": overrides_block.get("target", {}).get("id")
                    if isinstance(overrides_block.get("target"), dict)
                    else None,
                    "target_name": overrides_block.get("target", {}).get("name")
                    if isinstance(overrides_block.get("target"), dict)
                    else None,
                },
            )
        )
    address_pools = [
        ctx.ra_record(
            item,
            i,
            CiscoFTDAddressPool,
            {
                "source_representation": ("raw", ("addressPool", "addresses", "value")),
                "start_address": ("raw", ("startAddress", "start")),
                "end_address": ("raw", ("endAddress", "end")),
                "address_reuse_delay": ("raw", ("addressReuseDelay", "reuseDelay")),
            },
            source_path=f"objects/{collection}",
            address_family=family,
            override_metadata=override_metadata(item),
        )
        for collection, family in (("ipv4addresspools", "IPv4"), ("ipv6addresspools", "IPv6"))
        for i, item in enumerate(objects.get(collection, []), 1)
    ]
    return {
        "network_addresses": network_addresses,
        "network_groups": network_groups,
        "network_address_overrides": network_address_overrides,
        "address_pools": address_pools,
    }
