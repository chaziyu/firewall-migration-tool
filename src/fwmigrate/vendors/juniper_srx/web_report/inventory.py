from __future__ import annotations

from typing import Any

from ..engineer_report import DEFERRED_ENGINEER_SECTIONS, build_engineer_sections
from ..transform.effective_state import EffectivePathStateIndex
from .objects import _address_group_row, _address_row
from .policies import _policy_rows
from .provenance import _detailed_provenance_rows, _inheritance_rows
from .shared import _project


def _effective_inventory_rows(result: Any) -> list[dict[str, Any]]:
    return _project(
        [
            {"scope": item.get("context"), **item}
            for item in result.derived.effective_objects
        ]
    )


_DEFERRED_DETAIL_SECTIONS = frozenset(
    {"services", "service_groups", "idp_rules", "utm_profiles"}
)


def _build_detail_rows(
    result: Any, section: str, state_index=None
) -> list[dict[str, Any]]:
    """Project one detail collection from the existing typed analysis."""
    rows: list[dict[str, Any]] = []
    if state_index is None and section in {"services", "service_groups"}:
        state_index = EffectivePathStateIndex(result.derived.inheritance_view)
    for context in result.config.iter_contexts():
        scope = (
            context.name
            if context.context_type == "root"
            else f"{context.context_type} {context.name}"
        )
        if section == "services":
            for item in context.applications.values():
                settings = item.terms or (item.top_level,)
                for term in settings:
                    rows.append(
                        {
                            "name": item.name,
                            "protocol": term.protocol,
                            "port": term.destination_ports,
                            "source_port": term.source_ports,
                            "protocol_number": term.protocol_number,
                            "icmp_type": term.icmp_type,
                            "icmp_code": term.icmp_code,
                            "application_protocol": term.application_protocol,
                            "inactivity_timeout": term.inactivity_timeout,
                            "description": item.description,
                            "scope": scope,
                            "term": getattr(term, "name", None),
                            "effective_state": state_index.state(
                                scope, ("applications", "application", item.name)
                            ),
                            "provenance": _project(getattr(item, "provenance", None)),
                        }
                    )
        if section == "service_groups":
            for item in context.application_sets.values():
                rows.append(
                    {
                        "name": item.name,
                        "members": item.applications,
                        "scope": scope,
                        "effective_state": state_index.state(
                            scope, ("applications", "application-set", item.name)
                        ),
                        "provenance": _project(getattr(item, "provenance", None)),
                    }
                )
        if section == "utm_profiles":
            for profile_type, profiles in (
                ("anti-virus", context.antivirus_profiles),
                ("web-filtering", context.web_filtering_profiles),
                ("content-filtering", context.content_filtering_profiles),
                ("anti-spam", context.anti_spam_profiles),
            ):
                rows.extend(
                    {
                        "context": scope,
                        "profile_type": profile_type,
                        "name": item.name,
                        "settings": item.model_dump(
                            mode="python", exclude={"name", "source_attributes"}
                        ),
                        "source_attributes": item.source_attributes,
                    }
                    for item in profiles.values()
                )
        if section == "idp_rules":
            for item in context.idp_policies.values():
                for rulebase, rules in item.rulebase.items():
                    for order, rule in enumerate(rules):
                        rows.append(
                            {
                                "context": scope,
                                "policy": item.name,
                                "rulebase": rulebase,
                                "name": rule.name,
                                "order": order,
                                "match": rule.match,
                                "exceptions": rule.exceptions,
                                "action": rule.action,
                                "severity": rule.severity,
                                "source_attributes": rule.source_attributes,
                            }
                        )
    return rows


def _detail_counts(config: Any) -> dict[str, int]:
    counts = dict.fromkeys(_DEFERRED_DETAIL_SECTIONS, 0)
    for context in config.iter_contexts():
        counts["services"] += sum(
            len(item.terms) or 1 for item in context.applications.values()
        )
        counts["service_groups"] += len(context.application_sets)
        counts["idp_rules"] += sum(
            len(rules)
            for item in context.idp_policies.values()
            for rules in item.rulebase.values()
        )
        counts["utm_profiles"] += sum(
            len(items)
            for items in (
                context.antivirus_profiles,
                context.web_filtering_profiles,
                context.content_filtering_profiles,
                context.anti_spam_profiles,
            )
        )
    return counts


def _deferred_rows(result: Any, section: str) -> list[dict[str, Any]]:
    config = result.config
    if section in _DEFERRED_DETAIL_SECTIONS:
        return _build_detail_rows(result, section)
    if section in DEFERRED_ENGINEER_SECTIONS:
        return build_engineer_sections(config, _project, only=section).get(section, [])
    if section == "source_inventory":
        return _project(result.inventory_items)
    if section == "effective_objects":
        return _effective_inventory_rows(result)
    if section == "inheritance":
        return _inheritance_rows(
            {
                "effective_statements": result.derived.inheritance.get(
                    "effective_commands", ()
                ),
                "candidates": result.derived.inheritance.get("candidates", ()),
            }
        )
    if section == "group_inheritance":
        return _inheritance_rows(result.derived.inheritance_view)
    if section == "detailed_provenance":
        return _detailed_provenance_rows(config)
    state_index = EffectivePathStateIndex(result.derived.inheritance_view)
    rows = []
    if section == "addresses":
        for context in config.iter_contexts():
            scope = (
                context.name
                if context.context_type == "root"
                else f"{context.context_type} {context.name}"
            )
            for book in context.address_books.values():
                for item in book.addresses.values():
                    rows.append(_address_row(item, scope, book.name, state_index))
    elif section == "address_groups":
        for context in config.iter_contexts():
            scope = (
                context.name
                if context.context_type == "root"
                else f"{context.context_type} {context.name}"
            )
            for book in context.address_books.values():
                for item in book.address_sets.values():
                    rows.append(_address_group_row(item, scope, book.name, state_index))
    elif section == "policies":
        for context in config.iter_contexts():
            scope = (
                context.name
                if context.context_type == "root"
                else f"{context.context_type} {context.name}"
            )
            rows.extend(_policy_rows(context, scope, state_index))
    else:
        raise ValueError(f"Unsupported Juniper preview section: {section}")
    return rows
