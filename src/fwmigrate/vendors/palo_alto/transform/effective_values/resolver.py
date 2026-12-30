"""Version-aware PAN-OS effective-value resolver (never mutates source state)."""

from __future__ import annotations

from ..common.normalization import is_standalone_panos_11_1
from .models import PANEffectiveValue, rule_identity
from .registry import defaults_for_domain


def predefined_service_ports(config) -> dict[str, tuple[str, ...]]:
    """Versioned vendor definitions, never inserted into explicit source objects."""
    if not is_standalone_panos_11_1(config.source_version, config.scopes):
        return {}
    return {"service-http": ("80", "8080"), "service-https": ("443",)}


def derive_effective_values(config) -> tuple[PANEffectiveValue, ...]:
    """Derive documented, version-specific defaults for standalone PAN-OS 11.1."""
    version = config.source_version or ""
    if not is_standalone_panos_11_1(version, config.scopes):
        return ()
    specs = defaults_for_domain("firewall.security_rule", version)
    if not specs:
        return ()
    # Only documented local rule behavior is derived; disabled/negation/category remain unknown.
    return tuple(
        PANEffectiveValue(
            identity=rule_identity(rule),
            field=spec.field,
            value=spec.value,
            version=version,
            reference=spec.reference,
            origin="VENDOR_DEFAULT",
        )
        for rule in config.firewall.security_rules
        if rule.scope and rule.scope.kind == "vsys" and rule.rulebase_position in {None, "local"}
        for spec in specs
        if getattr(rule, spec.field) is None and spec.field not in rule.explicit_fields
    )


def effective_value(derived, rule, field: str):
    """Look up a derived effective value for a rule field from cached derived views."""
    return getattr(derived, "effective_value_index", {}).get((rule_identity(rule), field))


__all__ = [
    "derive_effective_values",
    "effective_value",
    "predefined_service_ports",
]
