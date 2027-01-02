"""Generic, evidence-preserving projection for straightforward source collections."""

from __future__ import annotations

from ...identity import source_identity
from ...model.common.scope import PANSourceScope, pan_scope_identity
from ...model.config import get_panos_collection


def project_source_collection(context, collection: str):
    """Project typed source fields without reinterpreting their semantics."""
    for item in get_panos_collection(context.config, collection):
        yield project_source_item(context, item)


def project_source_item(context, item):
    """Project one typed source object for streaming format-specific rendering."""
    fields = item.model_dump(
        mode="json",
        exclude={"scope", "raw_extra", "explicit_fields", "public_key"},
    )
    scope = item if isinstance(item, PANSourceScope) else getattr(item, "scope", None)
    scope_fields = {
        "scope": pan_scope_identity(scope) if scope else "<unscoped>",
        "scope_type": scope.kind if scope else None,
        "scope_name": scope.name if scope else None,
        "device_name": scope.device_name if scope else None,
        "device_serial": scope.device_serial if scope else None,
        "device_group": scope.device_group if scope else None,
        "parent_device_group": scope.parent_device_group if scope else None,
        "vsys": scope.vsys if scope else None,
        "template": scope.template_provenance.get("template") if scope else None,
        "template_stack": scope.template_stack if scope else None,
        "rulebase_position": getattr(item, "rulebase_position", None),
    }
    identity = source_identity(item)
    return {
        **fields,
        "source_identity": list(identity),
        "additional_settings": item.raw_extra,
        "explicit_fields": sorted(item.explicit_fields),
        "review": list(context.review_reasons(item)),
        **scope_fields,
    }


__all__ = ["project_source_collection", "project_source_item"]
