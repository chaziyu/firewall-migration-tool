"""PAN-OS object evidence rows and scoped address reference edges."""

from __future__ import annotations

from collections import defaultdict

from fwmigrate.source_reporting.object_relationships import (
    address_object_id,
    pan_reference_owner_id,
    pan_scope_key,
    source_identity_key,
)

from .relationships.associations import address_interface_associations
from .transform.objects.address import classify_address


def pan_edges(config, resolutions):
    """Build address reference evidence edges from existing scoped PAN-OS resolutions."""
    targets = defaultdict(list)
    for item in (*config.objects.addresses, *config.objects.address_groups):
        targets[item.source_path, pan_scope_key(item.scope), item.name].append(
            address_object_id(("palo_alto", *source_identity_key(item)))
        )
    sections = {"policy": "policies", "nat": "nat", "address-group": "address_groups"}
    for ref in resolutions:
        if "address" not in ref.expected_family or ref.resolution_reason in {
            "PAN-OS special value",
            "PAN-OS address literal",
        }:
            continue
        candidates = targets.get(
            (ref.target_source_path, pan_scope_key(ref.resolved_target_scope), ref.reference_name), ()
        )
        status = "ambiguous" if len(candidates) > 1 else ref.status.lower()
        if not candidates and status == "resolved":
            status = "unresolved"
        yield dict(
            source_object_id=pan_reference_owner_id(ref),
            source_name=ref.owner_name,
            source_section=sections.get(ref.owner_family),
            scope_id=pan_scope_key(ref.source_scope),
            configured_name=ref.reference_name,
            reference_field=ref.owner_field,
            reference_type=ref.owner_family,
            resolution_status=status,
            resolution_reason=ref.resolution_reason,
            target_object_id=candidates[0] if len(candidates) == 1 and status == "resolved" else None,
        )


def address_rows(analysis):
    """Project only the fields needed for analysis, using inventory identities and semantics."""
    config = analysis.config
    relationships = getattr(analysis.derived, "relationships", None)
    interfaces = (
        relationships.address_interfaces
        if relationships is not None and relationships.address_interfaces is not None
        else address_interface_associations(config)
    )
    for item in config.objects.addresses:
        identity = source_identity_key(item)
        semantics = classify_address(item)
        yield dict(
            object_id=address_object_id(("palo_alto", *identity)),
            name=item.name,
            scope_id=pan_scope_key(item.scope),
            source_section="address",
            address_kind=semantics.address_kind.value,
            normalized_value=semantics.normalized_value,
            value=semantics.source_value,
            associated_interface=", ".join(interfaces.get(identity.record_key, ())) or None,
        )


__all__ = ["address_rows", "pan_edges"]
