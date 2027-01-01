"""Reference and relationship validation rules consuming canonical relationship results."""

from __future__ import annotations

from ..collector import PANValidationCollector
from ..context import PANValidationContext


def validate_references(context: PANValidationContext, collector: PANValidationCollector) -> None:
    for item in context.relationships.reference_resolutions:
        if item.resolution_reason.startswith("NETWORK_ADDRESS_OBJECT_REVIEW:"):
            detail = item.resolution_reason.split(": ", 1)[1]
            collector.add(
                "warning",
                "reference",
                f"named network address {item.reference_name!r} requires review: {detail}",
                field=item.owner_field,
                code="PAN_NETWORK_ADDRESS_REVIEW",
                category="relationship",
                scope=item.source_scope,
                source_name=item.owner_name,
                object_type=item.owner_family,
                source_path=item.owner_source_path,
                identity=item.owner_identity,
                evidence=item.reference_name,
            )
            continue
        if item.status == "SOURCE_ONLY" and item.resolution_reason.startswith("EXTRACTION_INCOMPLETE"):
            collector.add(
                "warning",
                "reference",
                f"source-only PAN-OS reference {item.reference_name!r}: extraction incomplete",
                field=item.owner_field,
                code="PAN_REFERENCE_SOURCE_ONLY",
                category="relationship",
                scope=item.source_scope,
                source_name=item.owner_name,
                object_type=item.owner_family or "reference",
                source_path=item.owner_source_path,
                identity=item.owner_identity,
                evidence=item.reference_name,
            )
        if item.status in {"UNRESOLVED", "AMBIGUOUS"}:
            disabled_tunnel = (
                item.status == "UNRESOLVED"
                and item.owner_family == "ipsec-tunnel"
                and item.owner_field == "tunnel_interface"
                and context.disabled_tunnels.get(item.owner_identity) == "yes"
            )
            code = "PAN_REFERENCE_AMBIGUOUS" if item.status == "AMBIGUOUS" else "PAN_REFERENCE_UNRESOLVED"
            collector.add(
                "warning" if disabled_tunnel or item.status == "AMBIGUOUS" else "error",
                "reference",
                f"{item.status.lower()} PAN-OS reference {item.reference_name!r} in {item.owner_name or '<unnamed>'}.{item.owner_field}",
                field=item.owner_field,
                code=code,
                category="relationship",
                scope=item.source_scope,
                source_name=item.owner_name,
                object_type=item.owner_family or "reference",
                source_path=item.owner_source_path,
                identity=item.owner_identity,
                evidence=item.reference_name,
            )

    for item in context.relationships.relationship_issues:
        # Avoid duplicating scope_hierarchy.issues already reported as errors by validate_scopes.
        if item.category == "scope":
            continue
        collector.add(
            "warning",
            "relationship",
            item.message,
            field=item.field,
            code="PAN_RELATIONSHIP_ISSUE",
            category="relationship",
            scope=item.source_scope,
            source_name=item.source_name,
            object_type=item.category,
            evidence=item.message,
        )


__all__ = ["validate_references"]
