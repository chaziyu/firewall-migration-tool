"""PAN-OS security profile interpretation and FortiGate UTM profile mapping."""
from .source_scope import in_scope


_PROFILE_TYPE_TO_FG_FIELD = {
    "antivirus": "av-profile",
    "virus": "av-profile",
    "vulnerability": "ips-sensor",
    "anti-spyware": "ips-sensor",
    "spyware": "ips-sensor",
    "url-filtering": "webfilter-profile",
    "file-blocking": "file-filter-profile",
    "data-filtering": "dlp-profile",
}

_GROUP_ATTR_TO_KIND = (
    ("antivirus", "antivirus"),
    ("vulnerability", "vulnerability"),
    ("anti_spyware", "anti-spyware"),
    ("url_filtering", "url-filtering"),
    ("file_blocking", "file-blocking"),
    ("data_filtering", "data-filtering"),
)

_UNSUPPORTED_GROUP_ATTRS = ("wildfire_analysis", "gtp", "sctp", "ai_security")


def is_verified_empty_profile_setting(profile_setting) -> bool:
    if profile_setting is None:
        return True
    return not profile_setting.groups and not profile_setting.profiles and not profile_setting.raw_extra


def collect_rule_profile_refs(source, scope, obj) -> tuple[list[tuple[str, str]], list[str]]:
    setting = getattr(obj, "profile_setting", None)
    if is_verified_empty_profile_setting(setting):
        return [], []
    refs: list[tuple[str, str]] = []
    errors: list[str] = []
    if setting.raw_extra:
        errors.append("Unsupported security profile_setting attributes require manual review.")
    groups_by_name: dict[str, list] = {}
    for group in getattr(source, "security_profile_groups", ()):
        if in_scope(group, scope) and group.name:
            groups_by_name.setdefault(group.name, []).append(group)
    for group_name in setting.groups or ():
        matches = groups_by_name.get(group_name, [])
        if len(matches) != 1:
            errors.append(f"Unresolved or ambiguous security profile group: {group_name}.")
            continue
        group = matches[0]
        if group.raw_extra or any(getattr(group, attr, None) for attr in _UNSUPPORTED_GROUP_ATTRS):
            errors.append(f"Security profile group '{group_name}' contains unsupported profile types.")
        for attr, kind in _GROUP_ATTR_TO_KIND:
            for member in getattr(group, attr, None) or ():
                refs.append((kind, member))
    for raw_kind, members in (setting.profiles or {}).items():
        kind = raw_kind.replace("_", "-").lower()
        if kind not in _PROFILE_TYPE_TO_FG_FIELD:
            errors.append(f"Unsupported security profile type '{raw_kind}' requires manual UTM mapping.")
            continue
        for member in members or ():
            refs.append((kind, member))
    return list(dict.fromkeys(refs)), list(dict.fromkeys(errors))


def resolve_policy_inspection(ctx, obj) -> tuple[dict[str, str], list[str]]:
    setting = getattr(obj, "profile_setting", None)
    if is_verified_empty_profile_setting(setting):
        return {"utm-status": "disable"}, []
    refs, errors = collect_rule_profile_refs(ctx.source, ctx.scope, obj)
    slots: dict[str, str] = {}
    for kind, name in refs:
        fg_field = _PROFILE_TYPE_TO_FG_FIELD[kind]
        mapped = ctx.options.security_profiles.get(f"{kind}:{name}")
        if not mapped:
            errors.append(f"Security profile '{kind}:{name}' requires a verified FortiGate target profile mapping.")
            continue
        if fg_field in slots and slots[fg_field] != mapped:
            errors.append(f"Conflicting FortiGate {fg_field} mappings for attached security profiles.")
            continue
        slots[fg_field] = mapped
    if not errors and slots:
        return {"utm-status": "enable", **slots}, []
    if not refs and not errors:
        return {"utm-status": "disable"}, ["Security profile_setting has no resolvable profiles; cannot silently disable inspection."]
    return {"utm-status": "disable"}, list(dict.fromkeys(errors))
