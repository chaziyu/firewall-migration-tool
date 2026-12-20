"""Read-only Check Point NAT migration views."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any

from ..model.common import CheckPointObjectReference, CheckPointSourceObject
from ..model.policy import CPNATRule
from ..model.source import CheckPointConfig
from ..relationships.references import CPReferenceIndex, CPReferenceKind, CPResolvedReference


@dataclass(frozen=True, slots=True)
class CPNATReference:
    reference: str
    uid: str | None = None
    name: str | None = None
    resolved_uid: str | None = None
    resolved_name: str | None = None
    status: str = "source_only"


@dataclass(frozen=True, slots=True)
class CPNATTransformIssue:
    message: str
    source_uid: str | None
    source_name: str | None
    domain: str | None
    source_field: str | None = None
    reference: str | None = None
    relationship_status: str | None = None


@dataclass(frozen=True, slots=True)
class CPNATMigrationView:
    source_kind: str
    source_uid: str | None
    source_name: str | None
    domain: str | None
    rule_order: int | None
    enabled: bool | None
    original_source: tuple[CPNATReference, ...] = ()
    original_destination: tuple[CPNATReference, ...] = ()
    original_service: tuple[CPNATReference, ...] = ()
    translated_source: tuple[CPNATReference, ...] | None = ()
    translated_destination: tuple[CPNATReference, ...] = ()
    translated_service: tuple[CPNATReference, ...] = ()
    translation_method: str | None = None
    owner_uid: str | None = None
    owner_name: str | None = None
    owner_kind: str | None = None
    install_on: tuple[CPNATReference, ...] = ()
    issues: tuple[CPNATTransformIssue, ...] = ()
    package_uid: str | None = None
    package_name: str | None = None
    auto_generated: bool | None = None
    reconciled_owner_uid: str | None = None
    reconciled_rule_uids: tuple[str, ...] = ()
    effective_precedence: int | None = None
    ordering_evidence: str | None = None
    stored_position: str | None = None


@dataclass(frozen=True, slots=True)
class CPNATTransformResult:
    views: tuple[CPNATMigrationView, ...] = ()
    issues: tuple[CPNATTransformIssue, ...] = ()
    effective_views: tuple[CPNATMigrationView, ...] = ()


def _reference(value: Any, owner: CheckPointSourceObject, field: str, index: CPReferenceIndex) -> CPNATReference:
    if isinstance(value, CheckPointObjectReference):
        key, uid, name = value.uid or value.name or "", value.uid, value.name
    elif isinstance(value, dict):
        uid, name = value.get("uid"), value.get("name")
        key = uid or name or ""
    else:
        key, uid, name = str(value or ""), None, str(value) if value else None
    expected = {
        "original_source": (CPReferenceKind.HOST, CPReferenceKind.NETWORK, CPReferenceKind.ADDRESS_RANGE, CPReferenceKind.ADDRESS, CPReferenceKind.GROUP, CPReferenceKind.GROUP_WITH_EXCLUSION),
        "original_destination": (CPReferenceKind.HOST, CPReferenceKind.NETWORK, CPReferenceKind.ADDRESS_RANGE, CPReferenceKind.ADDRESS, CPReferenceKind.GROUP, CPReferenceKind.GROUP_WITH_EXCLUSION),
        "translated_source": (CPReferenceKind.HOST, CPReferenceKind.NETWORK, CPReferenceKind.ADDRESS_RANGE, CPReferenceKind.ADDRESS, CPReferenceKind.GROUP, CPReferenceKind.GROUP_WITH_EXCLUSION),
        "translated_destination": (CPReferenceKind.HOST, CPReferenceKind.NETWORK, CPReferenceKind.ADDRESS_RANGE, CPReferenceKind.ADDRESS, CPReferenceKind.GROUP, CPReferenceKind.GROUP_WITH_EXCLUSION),
        "original_service": (CPReferenceKind.SERVICE, CPReferenceKind.SERVICE_GROUP),
        "translated_service": (CPReferenceKind.SERVICE, CPReferenceKind.SERVICE_GROUP),
        "install_on": (CPReferenceKind.GATEWAY, CPReferenceKind.CLUSTER),
    }.get(field, ())
    result = index.resolve(value, owner=owner, expected_kinds=expected, source_field=field)
    if isinstance(result, CPResolvedReference):
        target = result.target
        return CPNATReference(
            key, uid, name,
            target.uid if target else None,
            target.name if target else None,
            result.status,
        )
    return CPNATReference(key, uid, name, status=result.status)


def _references(values: Any, owner: CheckPointSourceObject, field: str, index: CPReferenceIndex) -> tuple[CPNATReference, ...]:
    return tuple(_reference(value, owner, field, index) for value in values or ())


def _reference_issues(view: CPNATMigrationView) -> tuple[CPNATTransformIssue, ...]:
    result = []
    for field in (
        "original_source", "original_destination", "original_service",
        "translated_source", "translated_destination", "translated_service", "install_on",
    ):
        for reference in getattr(view, field) or ():
            if reference.status in {"resolved", "source_only"}:
                continue
            result.append(CPNATTransformIssue(
                f"NAT {field} reference {reference.reference!r} is {reference.status}.",
                view.source_uid, view.source_name, view.domain,
                field, reference.reference, reference.status,
            ))
    return tuple(result)


def _scope_key(domain: str | None) -> str:
    return domain or "global"


def _is_auto_nat_rule(rule: CPNATRule) -> bool:
    return (
        rule.auto_generated is True
        or rule.automatic is True
        or (rule.object_type or "").lower() in {"automatic-nat-rule", "auto-nat-rule"}
    )


def _ref_matches_owner(ref: CPNATReference, owner: CheckPointSourceObject) -> bool:
    if owner.uid and owner.uid in {ref.resolved_uid, ref.uid, ref.reference}:
        return True
    if owner.name and owner.name in {ref.resolved_name, ref.name, ref.reference}:
        return True
    return False


def _methods_compatible(rule_method: str | None, owner_method: str | None) -> bool:
    if not rule_method or not owner_method:
        return True
    return rule_method.strip().lower() == owner_method.strip().lower()


def transform_nat(config: CheckPointConfig, references: CPReferenceIndex) -> CPNATTransformResult:
    rule_views: list[CPNATMigrationView] = []
    object_views: list[CPNATMigrationView] = []
    issues: list[CPNATTransformIssue] = []
    precedence_counters: dict[tuple[str, str | None], int] = {}

    for rule in config.nat_rules:
        if isinstance(rule, CPNATRule):
            domain = rule.domain_uid or rule.domain
            package_key = rule.package_uid or rule.package
            scope_pkg = (_scope_key(domain), package_key)
            backup_order = bool(rule.raw_extra.get("backup-ordering"))
            precedence = None if backup_order else precedence_counters.get(scope_pkg, 0) + 1
            if precedence is not None:
                precedence_counters[scope_pkg] = precedence
            is_auto = _is_auto_nat_rule(rule)
            view = CPNATMigrationView(
                "auto_generated_rule" if is_auto else "manual_rule",
                rule.uid, rule.name, domain,
                None if backup_order else rule.order, rule.enabled,
                _references(rule.original_source, rule, "original_source", references),
                _references(rule.original_destination, rule, "original_destination", references),
                _references(rule.original_service, rule, "original_service", references),
                _references(rule.translated_source, rule, "translated_source", references),
                _references(rule.translated_destination, rule, "translated_destination", references),
                _references(rule.translated_service, rule, "translated_service", references),
                rule.method, install_on=_references(rule.install_on, rule, "install_on", references),
                package_uid=rule.package_uid,
                package_name=rule.package,
                auto_generated=rule.auto_generated if rule.auto_generated is not None else is_auto,
                effective_precedence=precedence,
                ordering_evidence="unverified-backup-row-sequence" if backup_order else None,
                stored_position=rule.raw_extra.get("backup-position") if backup_order else None,
            )
            view_issues = _reference_issues(view)
            view = replace(view, issues=view_issues)
            rule_views.append(view)
            issues.extend(view_issues)

    unreconciled_object_views: list[CPNATMigrationView] = []
    owners = (*config.hosts, *config.networks, *config.address_ranges, *config.gateways, *config.clusters)
    for owner in owners:
        settings = owner.nat_settings
        if not isinstance(settings, dict) or settings.get("auto-rule") is not True:
            continue
        method = settings.get("method")
        hide_behind = settings.get("hide-behind")
        translated_value = settings.get("ipv4-address") or settings.get("ipv6-address")
        owner_domain = owner.domain_uid or owner.domain
        owner_ref = CPNATReference(owner.uid or owner.name or "", owner.uid, owner.name, owner.uid, owner.name, "source_owner")
        owner_issues: list[CPNATTransformIssue] = []
        if not method:
            owner_issues.append(CPNATTransformIssue(
                "Automatic NAT translation method is not explicit in the source settings.",
                owner.uid, owner.name, owner_domain,
                "nat_settings.method",
            ))
        gateway_hide = str(method or "").lower() == "hide" and str(hide_behind or "").lower() == "gateway"
        if not translated_value and not gateway_hide:
            issue = CPNATTransformIssue(
                "Automatic NAT hide target or translation address is not explicit in the source settings.",
                owner.uid, owner.name, owner_domain, "nat_settings.ipv4-address/ipv6-address",
            )
            owner_issues.append(issue)
        translated = (CPNATReference(str(translated_value)),) if translated_value else ()

        owner_scope = _scope_key(owner_domain)
        matched_indices: list[int] = []
        for idx, rule_view in enumerate(rule_views):
            if rule_view.source_kind != "auto_generated_rule":
                continue
            if _scope_key(rule_view.domain) != owner_scope:
                continue
            if not _methods_compatible(rule_view.translation_method, str(method) if method is not None else None):
                continue
            if any(_ref_matches_owner(ref, owner) for ref in (*rule_view.original_source, *rule_view.original_destination)):
                matched_indices.append(idx)

        owner_identity = owner.uid or owner.name
        reconciled_rule_uids: list[str] = []
        for idx in matched_indices:
            rule_view = rule_views[idx]
            rule_id = rule_view.source_uid or rule_view.source_name
            if rule_id:
                reconciled_rule_uids.append(rule_id)
            if rule_view.reconciled_owner_uid is None and owner_identity:
                rule_views[idx] = replace(rule_view, reconciled_owner_uid=owner_identity)

        if not matched_indices:
            owner_issues.append(CPNATTransformIssue(
                "Object-level automatic NAT has no corresponding generated row in the collected NAT rulebase; effective ordering is unverified.",
                owner.uid, owner.name, owner_domain,
                "nat_settings", owner_identity, "unreconciled_auto_nat",
            ))

        owner_issues_tuple = tuple(owner_issues)
        issues.extend(owner_issues_tuple)
        obj_view = CPNATMigrationView(
            "automatic_object_settings", owner.uid, owner.name, owner_domain,
            owner.order, None, original_source=(owner_ref,), translated_source=translated or None,
            translation_method=str(method) if method is not None else None,
            owner_uid=owner.uid, owner_name=owner.name, owner_kind=type(owner).__name__,
            issues=owner_issues_tuple,
            auto_generated=True,
            reconciled_owner_uid=owner_identity if matched_indices else None,
            reconciled_rule_uids=tuple(reconciled_rule_uids),
        )
        object_views.append(obj_view)
        if not matched_indices:
            unreconciled_object_views.append(obj_view)

    return CPNATTransformResult(
        views=tuple((*rule_views, *object_views)),
        issues=tuple(issues),
        effective_views=tuple((*rule_views, *unreconciled_object_views)),
    )


__all__ = ["CPNATMigrationView", "CPNATReference", "CPNATTransformIssue", "CPNATTransformResult", "transform_nat"]
