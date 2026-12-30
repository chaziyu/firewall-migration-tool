from __future__ import annotations

from typing import Any

from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope, pan_scope_identity

_EMPTY_SCOPE_FIELDS = {
    "scope": "<unscoped>",
    "scope_type": None,
    "scope_name": None,
    "device_name": None,
    "device_serial": None,
    "device_group": None,
    "parent_device_group": None,
    "vsys": None,
    "template": None,
    "template_stack": None,
}


def _scope_id(scope: PANSourceScope | None) -> str:
    return pan_scope_identity(scope) if scope else "<unscoped>"


def scope_fields(item: Any, *, scope_cache) -> dict[str, Any]:
    scope = item if isinstance(item, PANSourceScope) else getattr(item, "scope", None)
    if scope is None:
        base = _EMPTY_SCOPE_FIELDS
    else:
        cache_key = id(scope)
        base = scope_cache.get(cache_key)
        if base is None:
            base = {
                "scope": _scope_id(scope),
                "scope_type": scope.kind,
                "scope_name": scope.name,
                "device_name": scope.device_name,
                "device_serial": scope.device_serial,
                "device_group": scope.device_group,
                "parent_device_group": scope.parent_device_group,
                "vsys": scope.vsys,
                "template": scope.template_provenance.get("template"),
                "template_stack": scope.template_stack,
            }
            scope_cache[cache_key] = base
    return {**base, "rulebase_position": getattr(item, "rulebase_position", None)}
