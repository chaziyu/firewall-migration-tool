"""Firewall policy domain reference collection (security, default, and extended rules)."""

from __future__ import annotations

from functools import partial

from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from ....identity import source_identity
from ..index import ReferenceIndex
from ..models import PANReferenceResolution
from ..resolver import (
    append_profile_setting_references,
    append_user_reference,
    resolve_interface_reference,
    resolve_reference,
)


def source_address_families(index: ReferenceIndex) -> tuple[str, ...]:
    if "external-list" in index.present_families:
        return ("address", "address-group", "region", "external-list")
    return ("address", "address-group", "region")


def collect_firewall_references(
    config: PANOSConfig,
    index: ReferenceIndex,
    result: list[PANReferenceResolution],
) -> None:
    present_families = index.present_families
    source_families = source_address_families(index)

    for rule in config.firewall.security_rules:
        resolve_rule = partial(resolve_reference, index, rule, owner_family="policy", owner_identity=source_identity(rule))
        for field, names, families in (
            ("from_zones", rule.from_zones, ("zone",)),
            ("to_zones", rule.to_zones, ("zone",)),
            ("source", rule.source, source_families),
            ("destination", rule.destination, source_families),
            ("service", rule.service, ("service", "service-group")),
            ("schedule", (rule.schedule,) if rule.schedule else (), ("schedule",)),
            ("tags", rule.tags, ("tag",)),
        ):
            for name in names or ():
                result.append(resolve_rule(field, name, families))
        for name in rule.application or ():
            matched = bool(index.candidates("application-group", name, rule.scope))
            family = "application-group" if matched else "application"
            source_only = not (matched or index.candidates("application", name, rule.scope))
            result.append(resolve_rule("application", name, (family,), source_only=source_only))
        for name in rule.category or ():
            if name != "any" and index.candidates("custom-url-category", name, rule.scope):
                result.append(resolve_rule("category", name, ("custom-url-category",)))
        for name in rule.source_user or ():
            append_user_reference(result, index, rule, "source_user", name, "policy")
        if rule.log_setting:
            result.append(
                resolve_rule("log_setting", rule.log_setting, ("log-setting",), source_only="log-setting" not in present_families)
            )
        append_profile_setting_references(result, index, rule, "policy")

    for rule in config.firewall.default_security_rules:
        for name in rule.tags or ():
            result.append(resolve_reference(index, rule, "tags", name, ("tag",), owner_family="default-security-rule"))
        if rule.log_setting:
            result.append(
                resolve_reference(
                    index,
                    rule,
                    "log_setting",
                    rule.log_setting,
                    ("log-setting",),
                    owner_family="default-security-rule",
                    source_only="log-setting" not in present_families,
                )
            )
        append_profile_setting_references(result, index, rule, "default-security-rule")

    for ext_owner_family, rules in (
        ("qos-rule", config.firewall.qos_rules),
        ("decryption-rule", config.firewall.decryption_rules),
        ("tunnel-inspect-rule", config.firewall.tunnel_inspect_rules),
        ("app-override-rule", config.firewall.app_override_rules),
        ("authentication-rule", config.firewall.authentication_rules),
        ("dos-rule", config.firewall.dos_rules),
    ):
        collect_extended_rule_references(rules, ext_owner_family, index, result)


def collect_extended_rule_references(
    rules,
    ext_owner_family: str,
    index: ReferenceIndex,
    result: list[PANReferenceResolution],
) -> None:
    present_families = index.present_families
    source_families = source_address_families(index)
    for rule in rules:
        for field, names, families in (
            ("from_zones", getattr(rule, "from_zones", None), ("zone",)),
            ("to_zones", getattr(rule, "to_zones", None), ("zone",)),
            ("source", getattr(rule, "source", None), source_families),
            ("destination", getattr(rule, "destination", None), source_families),
            ("service", getattr(rule, "service", None), ("service", "service-group")),
            ("schedule", (rule.schedule,) if getattr(rule, "schedule", None) else (), ("schedule",)),
            ("tags", getattr(rule, "tags", None), ("tag",)),
        ):
            for name in names or ():
                result.append(resolve_reference(index, rule, field, name, families, owner_family=ext_owner_family))
        for iface_name in getattr(rule, "from_interfaces", None) or ():
            result.append(resolve_interface_reference(index, rule, "from_interfaces", iface_name, owner_family=ext_owner_family))
        for iface_name in getattr(rule, "to_interfaces", None) or ():
            result.append(resolve_interface_reference(index, rule, "to_interfaces", iface_name, owner_family=ext_owner_family))
        if getattr(rule, "egress_interface", None):
            result.append(resolve_interface_reference(index, rule, "egress_interface", rule.egress_interface, owner_family=ext_owner_family))
        for name in getattr(rule, "source_user", None) or ():
            append_user_reference(result, index, rule, "source_user", name, ext_owner_family)
        if getattr(rule, "log_setting", None):
            result.append(
                resolve_reference(
                    index,
                    rule,
                    "log_setting",
                    rule.log_setting,
                    ("log-setting",),
                    owner_family=ext_owner_family,
                    source_only="log-setting" not in present_families,
                )
            )
        if ext_owner_family == "dos-rule":
            protection = rule.protection or {}
            for field, settings in (
                ("protection", protection),
                ("protection.aggregate", protection.get("aggregate")),
                ("protection.classified", protection.get("classified")),
            ):
                name = settings.get("profile") if isinstance(settings, dict) else None
                if isinstance(name, str) and name:
                    result.append(
                        resolve_reference(
                            index, rule, f"{field}.profile", name, ("dos-protection-profile",), owner_family=ext_owner_family
                        )
                    )
        if getattr(rule, "profile", None):
            prof_family = "decryption-profile" if ext_owner_family == "decryption-rule" else f"{ext_owner_family}-profile"
            result.append(
                resolve_reference(
                    index,
                    rule,
                    "profile",
                    rule.profile,
                    (prof_family,),
                    owner_family=ext_owner_family,
                    source_only=prof_family not in present_families,
                )
            )


__all__ = ["collect_extended_rule_references", "collect_firewall_references", "source_address_families"]
