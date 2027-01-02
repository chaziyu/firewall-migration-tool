"""Overlap-aware L3/L4 policies, security profiles, and safe intrazone fallbacks."""
from .context import unsupported_fields
from .match_overlap import OverlapResult, policies_overlap, zones_overlap
from .naming import allocate_plan_names
from .objects import sanitize_comment
from .security_profiles import is_verified_empty_profile_setting, resolve_policy_inspection
from .source_scope import identity, in_scope
from fwmigrate.vendors.palo_alto.transform.effective_values import effective_value


def policy_choice(ctx, obj, field):
    explicit = getattr(obj, field)
    proposal = ctx.options.policy_settings.get(identity(obj, "policy"), {}).get(field)
    if explicit is not None and proposal is not None:
        raise ValueError("Target policy choices cannot override explicit source values")
    effective = effective_value(ctx.transformations, obj, field)
    if effective is not None and proposal is not None and proposal != effective:
        raise ValueError("Target policy choices cannot contradict verified source behavior")
    return explicit if explicit is not None else effective if effective is not None else proposal


def _validate_rule_type_zones(obj, rule_type, reasons):
    if rule_type == "intrazone":
        if not obj.from_zones or obj.from_zones != obj.to_zones or len(obj.from_zones) != 1 or "any" in obj.from_zones:
            reasons.append("Intrazone rule_type requires identical single explicit source and destination zones.")
    elif rule_type == "interzone":
        if not obj.from_zones or not obj.to_zones or "any" in obj.from_zones or "any" in obj.to_zones or not set(obj.from_zones).isdisjoint(set(obj.to_zones)):
            reasons.append("Interzone rule_type requires disjoint explicit source and destination zones.")


def policy_manual_reasons(obj, transformations, *, default_rules=False, source=None, scope=None, options=None):
    reasons = unsupported_fields(obj, {"from_zones", "to_zones", "source", "destination", "application", "service", "action", "source_user", "category",
         "negate_source", "negate_destination", "schedule", "rule_type", "log_start", "log_end", "disabled",
         "group_tag", "source_hip", "destination_hip", "profile_setting"})
    for field in ("source_hip", "destination_hip"):
        if getattr(obj, field) not in (None, ["any"]):
            reasons.append(f"Restricted {field} requires verified target endpoint matching.")
    if obj.rulebase_position not in {None, "local"} or obj.source_order is None:
        reasons.append("Only verified standalone local rule ordering is supported.")
    if obj.action not in {"allow", "drop"}:
        reasons.append("Only explicit allow/drop actions are verified; application-dependent deny and reset actions remain manual.")
    if obj.application != ["any"] or "application-default" in (obj.service or ()):
        reasons.append("App-ID and application-default conversion require manual implementation.")
    for field, allowed in (("source_user", (["any"], "any")), ("category", (["any"], "any")), ("rule_type", ("universal", "interzone", "intrazone"))):
        value = getattr(obj, field)
        if value is None:
            value = effective_value(transformations, obj, field)
        if value is not None and value not in allowed:
            reasons.append(f"Unsupported explicit {field} requires manual implementation.")
        if field == "rule_type" and value in {"intrazone", "interzone"}:
            _validate_rule_type_zones(obj, value, reasons)
    if obj.log_start == "yes" and obj.log_end == "no":
        reasons.append("Start-only logging has no verified equivalent and requires manual implementation.")
    if default_rules and (options is None or options.profile.get("intrazone_fallback") != "generate"):
        reasons.append("Explicit default security-rule behavior requires separate manual design.")
    if options is None and not is_verified_empty_profile_setting(getattr(obj, "profile_setting", None)):
        reasons.append("Security profile_setting requires verified FortiGate UTM profile mapping; cannot silently disable inspection.")
    return reasons


def plan_policies(ctx):
    rules = [r for r in ctx.source.firewall.security_rules if in_scope(r, ctx.scope)]
    rules.sort(key=lambda r: (r.source_order if r.source_order is not None else -1, r.source_path))
    names = allocate_plan_names(rules, "policy", limit=35)
    result = []
    active_preceding = []
    default_rules = any(in_scope(r, ctx.scope) for r in ctx.source.firewall.default_security_rules)
    for number, obj in enumerate(rules, 1):
        reasons = policy_manual_reasons(obj, ctx.transformations, default_rules=default_rules, source=ctx.source, scope=ctx.scope, options=ctx.options)
        for field in ("source_user", "category"):
            if policy_choice(ctx, obj, field) not in (["any"], "any"):
                reasons.append(f"Explicit unrestricted {field} or a reviewed target choice is required.")
        rule_type = policy_choice(ctx, obj, "rule_type")
        if rule_type not in {"universal", "interzone", "intrazone"}:
            reasons.append("Choose universal, interzone or intrazone target policy behavior; specialized rule types remain manual.")
        elif obj.rule_type is None:
            _validate_rule_type_zones(obj, rule_type, reasons)
        utm_settings, utm_reasons = resolve_policy_inspection(ctx, obj)
        reasons.extend(utm_reasons)
        settings = {"name": names[identity(obj, "policy")], "action": "accept" if obj.action == "allow" else "deny", "nat": "disable", **utm_settings}
        dependencies = [prev_item.key for prev_rule, prev_item in active_preceding if policies_overlap(ctx, prev_rule, obj) != OverlapResult.DISJOINT]
        for field, output, families in (("from_zones", "srcintf", ("zone",)), ("to_zones", "dstintf", ("zone",)),
                ("source", "srcaddr", ("address", "address_group")), ("destination", "dstaddr", ("address", "address_group")),
                ("service", "service", ("service", "service_group"))):
            values, deps, errors = ctx.resolve(obj, field, getattr(obj, field), families)
            settings[output] = values
            dependencies.extend(deps)
            reasons.extend(errors)
        if "application-default" in (obj.service or ()):
            reasons.append("application-default cannot become an unrestricted target service.")
        for field, output in (("negate_source", "srcaddr-negate"), ("negate_destination", "dstaddr-negate"), ("disabled", "status"), ("log_start", "logtraffic-start")):
            value = policy_choice(ctx, obj, field)
            if value not in {"yes", "no"}:
                reasons.append(f"Choose explicit target {field} behavior for the omitted source field.")
            else:
                enabled = (value == "no") if field == "disabled" else (value == "yes")
                settings[output] = "enable" if enabled else "disable"
        logging = policy_choice(ctx, obj, "log_end")
        if logging not in {"yes", "no"}:
            reasons.append("Choose explicit target log_end behavior.")
        settings["logtraffic"] = "all" if logging == "yes" else "disable"
        if policy_choice(ctx, obj, "log_start") == "yes" and logging == "no":
            reasons.append("Start-only logging has no verified equivalent and requires manual implementation.")
        if obj.action == "drop":
            settings["send-deny-packet"] = "disable"
        schedule = policy_choice(ctx, obj, "schedule")
        if obj.schedule is None and schedule == "always":
            settings["schedule"] = "always"
        else:
            values, deps, errors = ctx.resolve(obj, "schedule", [schedule] if schedule else None, ("schedule",))
            settings["schedule"] = values
            dependencies.extend(deps)
            reasons.extend(errors)
        if obj.description is not None:
            comments = sanitize_comment(obj.description)
            if comments:
                settings["comments"] = comments
        item = ctx.item(obj, "policy", "firewall policy", settings, dependencies, reasons, target_name=str(number))
        result.append(item)
        # Preserve active predecessors across disabled rows, including supported denies omitted from partial approval.
        if obj.disabled != "yes":
            active_preceding.append((obj, item))
    return result


def plan_default_policies(ctx, zones, policies, *, start_index=1):
    """Generate conservative same-zone fallback policies when intrazone_fallback='generate'."""
    from ..models import FGPlannedItem

    defaults = [r for r in ctx.source.firewall.default_security_rules if in_scope(r, ctx.scope)]
    blocking_reasons = []
    for rule in defaults:
        if rule.raw_extra or not is_verified_empty_profile_setting(getattr(rule, "profile_setting", None)):
            blocking_reasons.append(f"Default security rule '{rule.name}' has unsupported settings or active profile_setting.")
        if rule.name == "intrazone-default" and (rule.action not in {None, "allow"} or rule.disabled == "yes"):
            blocking_reasons.append("Overridden intrazone-default security rule requires manual design.")
        if rule.name == "interzone-default" and (rule.action not in {None, "deny"} or rule.disabled == "yes"):
            blocking_reasons.append("Overridden interzone-default security rule requires manual design.")
    if blocking_reasons:
        return [FGPlannedItem(
            "default-behavior:" + ctx.options.source_scope, "manual", ctx.options.source_scope,
            "Default security and intrazone behavior", "", "default_behavior", ctx.options.vdom, "",
            reasons=tuple(dict.fromkeys(blocking_reasons)), disposition="BLOCK",
        )]
    active_rules = [r for r in ctx.source.firewall.security_rules if in_scope(r, ctx.scope) and r.disabled != "yes"]
    active_rules.sort(key=lambda r: (r.source_order if r.source_order is not None else -1, r.source_path))
    policies_by_name = {p.source_name: p for p in policies}
    generated = []
    for offset, zone in enumerate(zones):
        deps = [zone.key]
        for rule in active_rules:
            if (zones_overlap(rule.from_zones, [zone.source_name]) != OverlapResult.DISJOINT
                    and zones_overlap(rule.to_zones, [zone.source_name]) != OverlapResult.DISJOINT):
                if rule.name in policies_by_name:
                    deps.append(policies_by_name[rule.name].key)
        generated.append(FGPlannedItem(
            f"default-intrazone:{zone.key}",
            "policy",
            zone.source_scope,
            f"PAN-Default-{zone.source_name}-Intrazone",
            "default-security-rules/intrazone-default",
            str(start_index + offset),
            ctx.options.vdom,
            "firewall policy",
            settings=(
                ("name", (f"PAN-Default-{zone.target_name[:18]}-Intra",)),
                ("srcintf", (zone.target_name,)),
                ("dstintf", (zone.target_name,)),
                ("srcaddr", ("all",)),
                ("dstaddr", ("all",)),
                ("service", ("ALL",)),
                ("schedule", ("always",)),
                ("action", ("accept",)),
                ("status", ("enable",)),
                ("nat", ("disable",)),
                ("utm-status", ("disable",)),
                ("logtraffic", ("disable",)),
            ),
            dependencies=tuple(dict.fromkeys(deps)),
        ))
    return generated
