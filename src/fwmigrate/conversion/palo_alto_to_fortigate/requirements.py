"""Explicit placement requirements presented before review."""
from .planning.source_scope import identity, in_scope, select_source_scope, source_scopes
from .planning.policies import policy_manual_reasons
from .planning.security_profiles import collect_rule_profile_refs
from .options import POLICY_CHOICES
from fwmigrate.vendors.palo_alto.transform.effective_values import effective_value


def build_mapping_requirements(source, derived, options):
    scope, findings = select_source_scope(source, options)
    manual = []
    rows = [{"key": "source_scope", "label": "Source device / VSYS", "choices": source_scopes(source), "value": options.source_scope},
            {"key": "vdom", "label": "Target VDOM", "value": options.vdom}]
    if scope is not None:
        for family, items, values in (("zones", source.zones, options.zones), ("routers", source.virtual_routers, options.routers)):
            for item in items:
                if in_scope(item, scope) or (family == "routers" and item.scope and item.scope.device_name == scope.device_name):
                    rows.append({"key": f"{family}:{item.name}", "label": f"{'Target VRF for router' if family == 'routers' else 'Target zone for'}: {item.name}", "value": values.get(item.name)})
        names = set()
        for zone in source.zones:
            if in_scope(zone, scope):
                names.update(zone.members or ())
        for imported in source.interface_imports:
            if in_scope(imported, scope):
                names.update(imported.interfaces or ())
        for item in (*source.interfaces, *source.interface_units):
            if item.name in names:
                names.add(getattr(item, "parent", None))
        for item in source.interfaces:
            if item.scope and item.scope.device_name == scope.device_name and getattr(item, "aggregate_group", None) in names:
                names.add(item.name)
        tunnel_interfaces = {
            t.tunnel_interface
            for t in getattr(source, "ipsec_tunnels", ())
            if t.tunnel_interface and t.scope and t.scope.device_name == scope.device_name
        }
        for name in sorted(n for n in names if n):
            matches = [item for item in (*source.interfaces, *source.interface_units)
                       if item.name == name and item.scope and item.scope.device_name == scope.device_name]
            if name in tunnel_interfaces:
                continue
            if len(matches) == 1 and matches[0].interface_family not in {"ethernet", "aggregate-ethernet", "loopback"}:
                manual.append({"source_name": name, "reasons": ["Only Layer 3 ethernet, aggregate-ethernet, VLAN units and loopback interfaces are supported."]})
                continue
            rows.append({"key": f"interfaces:{name}", "label": f"Interface: {name}", "value": options.interfaces.get(name)})
        default_rules = any(in_scope(r, scope) for r in source.default_security_rules)
        seen_profiles: set[tuple[str, str]] = set()
        for rule in source.security_rules:
            if not in_scope(rule, scope):
                continue
            reasons = policy_manual_reasons(rule, derived, default_rules=default_rules, source=source, scope=scope, options=options)
            refs, profile_errors = collect_rule_profile_refs(source, scope, rule)
            for kind, name in refs:
                if (kind, name) not in seen_profiles:
                    seen_profiles.add((kind, name))
                    rows.append({
                        "key": f"security_profiles:{kind}:{name}",
                        "label": f"Target FortiGate profile for PAN-OS {kind}: {name}",
                        "value": options.security_profiles.get(f"{kind}:{name}"),
                    })
            if reasons or profile_errors:
                manual.append({"source_name": rule.name, "reasons": list(dict.fromkeys([*reasons, *profile_errors]))})
                continue
            key = identity(rule, "policy")
            for field, values in POLICY_CHOICES.items():
                if getattr(rule, field) is None and effective_value(derived, rule, field) is None:
                    rows.append({"key": f"policy:{key}:{field}", "label": f"{rule.name}: omitted {field} — explicit target choice",
                                 "policy_key": key, "field": field, "choices": values,
                                 "value": options.policy_settings.get(key, {}).get(field)})
    def visible(items):
        return scope is not None and any(in_scope(item, scope) for item in items)
    return {"decisions": rows, "findings": list(findings), "source_scopes": source_scopes(source),
            "manual": manual,
            "has_schedules": visible(source.schedules),
            "has_dnat": visible([r for r in source.nat_rules if r.destination_translation is not None]),
            "has_pool_snat": visible([r for r in source.nat_rules if r.source_translation is not None and getattr(r.source_translation, "translated_addresses", None)])}
