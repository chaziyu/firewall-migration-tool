"""Scope-aware classification for PAN-OS extraction and validation issues."""
from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity

from ..models import FGScopedFinding


TRAFFIC_FAMILIES = frozenset({"interface", "zone", "static_route", "nat", "ip_pool", "dnat_address", "policy", "vpn"})
NON_BLOCKING_SCOPES = frozenset({"INFORMATIONAL", "REVIEW_REQUIRED"})

_PLANNED_DOMAIN_FAMILIES: dict[str, tuple[str, ...]] = {
    "address": ("address",),
    "address-group": ("address_group",),
    "service": ("service",),
    "service-group": ("service_group",),
    "schedule": ("schedule",),
    "zone": ("zone",),
    "interface": ("interface",),
    "interface-unit": ("interface",),
    "route": ("static_route",),
    "static-route": ("static_route",),
    "nat": ("nat", "ip_pool", "dnat_address"),
    "policy": ("policy",),
    "security-rule": ("policy",),
    "security-profile-group": ("policy",),
    "antivirus-profile": ("policy",),
    "vulnerability-profile": ("policy",),
    "anti-spyware-profile": ("policy",),
    "url-filtering-profile": ("policy",),
    "file-blocking-profile": ("policy",),
    "data-filtering-profile": ("policy",),
    "wildfire-analysis-profile": ("policy",),
}

_TRAFFIC_DOMAINS = frozenset({
    "ipsec-tunnel",
    "ike-gateway",
    "ike-crypto-profile",
    "ipsec-crypto-profile",
    "pbf-rule",
    "sdwan-rule",
    "sdwan-interface-profile",
    "sdwan-path-quality-profile",
    "sdwan-traffic-distribution-profile",
    "sdwan-saas-quality-profile",
    "sdwan-error-correction-profile",
    "virtual-router",
    "logical-router",
    "decryption-rule",
    "decryption-profile",
    "tunnel-inspect-rule",
    "app-override-rule",
    "dos-rule",
    "dos-protection-profile",
    "zone-protection-profile",
    "default-security-rule",
})

_ADMIN_DOMAINS = frozenset({
    "administrator",
    "admin-role",
    "local-user",
    "local-user-group",
    "group-mapping",
    "certificate",
    "ssl-tls-service-profile",
    "dhcp-server",
    "globalprotect-portal",
    "globalprotect-gateway",
    "authentication-profile",
    "authentication-sequence",
    "authentication-rule",
    "bfd-profile",
    "qos-rule",
    "interface-management-profile",
    "tag",
    "log-setting",
})

_GLOBAL_EXTRACTION_MESSAGE = "Source extraction or topology is incomplete; correct the source before executable conversion."
_GLOBAL_VALIDATION_MESSAGE = "Source validation errors require correction before conversion."


def _is_in_selected_scope(issue_scope: str, selected_scope) -> bool:
    if issue_scope == "shared" or issue_scope.startswith("shared:"):
        return True
    if issue_scope == pan_scope_identity(selected_scope):
        return True
    if issue_scope.startswith("device:"):
        device = selected_scope.device_serial or selected_scope.device_name
        if not device:
            return False
        return issue_scope == f"device:{device}" or issue_scope.endswith(f":device:{device}")
    return False


def _match_item_keys(items, *, source_scope: str | None, source_path: str | None, source_name: str | None, families: tuple[str, ...] = ()) -> tuple[str, ...]:
    if not source_name:
        return ()
    matched = []
    for item in items:
        if item.family == "manual":
            continue
        if source_scope is not None and item.source_scope != source_scope:
            continue
        if item.source_name != source_name:
            continue
        path_ok = source_path is not None and item.source_path == source_path
        family_ok = bool(families) and item.family in families
        if path_ok or family_ok:
            matched.append(item.key)
    return tuple(dict.fromkeys(matched))


def classify_extraction_findings(extraction_issues, items, scope) -> tuple[FGScopedFinding, ...]:
    findings = []
    for diagnostic in extraction_issues:
        if diagnostic.scope is None or not diagnostic.domain:
            findings.append(FGScopedFinding(
                code="SOURCE_EXTRACTION_UNBOUNDED",
                message=_GLOBAL_EXTRACTION_MESSAGE,
                severity="error",
                scope="GLOBAL_FATAL",
                source_path=diagnostic.source_path,
                source_scope=pan_scope_identity(diagnostic.scope) if diagnostic.scope else None,
            ))
            continue
        issue_scope = pan_scope_identity(diagnostic.scope)
        if scope is not None and not _is_in_selected_scope(issue_scope, scope):
            findings.append(FGScopedFinding(
                code="OUT_OF_SCOPE_EXTRACTION",
                message=f"Out-of-scope extraction issue ({diagnostic.domain}): {diagnostic.message}",
                severity="info",
                scope="INFORMATIONAL",
                source_path=diagnostic.source_path,
                source_scope=issue_scope,
            ))
            continue
        domain = diagnostic.domain
        message = f"Source extraction issue ({domain}): {diagnostic.message}"
        if domain in _PLANNED_DOMAIN_FAMILIES:
            families = _PLANNED_DOMAIN_FAMILIES[domain]
            matched = _match_item_keys(items, source_scope=issue_scope, source_path=diagnostic.source_path,
                                       source_name=diagnostic.source_name, families=families)
            if matched:
                findings.append(FGScopedFinding(
                    code="SOURCE_EXTRACTION_ITEM",
                    message=message,
                    severity="error",
                    scope="ITEM",
                    affected_item_keys=matched,
                    source_path=diagnostic.source_path,
                    source_scope=issue_scope,
                ))
            else:
                findings.append(FGScopedFinding(
                    code="SOURCE_EXTRACTION_FAMILY",
                    message=message,
                    severity="error",
                    scope="FAMILY",
                    affected_families=families,
                    source_path=diagnostic.source_path,
                    source_scope=issue_scope,
                ))
        elif domain in _TRAFFIC_DOMAINS:
            findings.append(FGScopedFinding(
                code="SOURCE_EXTRACTION_TRAFFIC",
                message=message,
                severity="error",
                scope="TRAFFIC_REGION",
                affected_families=tuple(sorted(TRAFFIC_FAMILIES)),
                source_path=diagnostic.source_path,
                source_scope=issue_scope,
            ))
        elif domain in _ADMIN_DOMAINS:
            findings.append(FGScopedFinding(
                code="SOURCE_EXTRACTION_REVIEW",
                message=message,
                severity="warning",
                scope="REVIEW_REQUIRED",
                source_path=diagnostic.source_path,
                source_scope=issue_scope,
            ))
        else:
            findings.append(FGScopedFinding(
                code="SOURCE_EXTRACTION_UNBOUNDED",
                message=_GLOBAL_EXTRACTION_MESSAGE,
                severity="error",
                scope="GLOBAL_FATAL",
                source_path=diagnostic.source_path,
                source_scope=issue_scope,
            ))
    return tuple(dict.fromkeys(findings))


def classify_validation_findings(validation_issues, items, scope) -> tuple[FGScopedFinding, ...]:
    findings = []
    for issue in validation_issues:
        if issue.severity != "error":
            continue
        if issue.domain == "scope":
            findings.append(FGScopedFinding(
                code="SOURCE_SCOPE_ERROR",
                message=issue.message,
                severity="error",
                scope="GLOBAL_FATAL",
                source_path=issue.source_path,
                source_scope=issue.scope_identity,
            ))
            continue
        if scope is not None and issue.scope_identity and not _is_in_selected_scope(issue.scope_identity, scope):
            findings.append(FGScopedFinding(
                code="OUT_OF_SCOPE_VALIDATION",
                message=f"Out-of-scope source validation error: {issue.message}",
                severity="info",
                scope="INFORMATIONAL",
                source_path=issue.source_path,
                source_scope=issue.scope_identity,
            ))
            continue
        target_domain = issue.object_type or issue.domain
        candidate_families = _PLANNED_DOMAIN_FAMILIES.get(target_domain, ()) or _PLANNED_DOMAIN_FAMILIES.get(issue.domain, ())
        matched = ()
        if candidate_families or issue.domain == "reference":
            matched = _match_item_keys(items, source_scope=issue.scope_identity, source_path=issue.source_path,
                                       source_name=issue.source_name, families=candidate_families)
        if matched:
            findings.append(FGScopedFinding(
                code="SOURCE_VALIDATION_ITEM",
                message=f"Source validation error: {issue.message}",
                severity="error",
                scope="ITEM",
                affected_item_keys=matched,
                source_path=issue.source_path,
                source_scope=issue.scope_identity,
            ))
        elif candidate_families:
            findings.append(FGScopedFinding(
                code="SOURCE_VALIDATION_FAMILY",
                message=f"Source validation error: {issue.message}",
                severity="error",
                scope="FAMILY",
                affected_families=candidate_families,
                source_path=issue.source_path,
                source_scope=issue.scope_identity,
            ))
        elif target_domain in _TRAFFIC_DOMAINS:
            findings.append(FGScopedFinding(
                code="SOURCE_VALIDATION_TRAFFIC",
                message=f"Source validation error ({target_domain}): {issue.message}",
                severity="error",
                scope="TRAFFIC_REGION",
                affected_families=tuple(sorted(TRAFFIC_FAMILIES)),
                source_path=issue.source_path,
                source_scope=issue.scope_identity,
            ))
        elif target_domain in _ADMIN_DOMAINS:
            findings.append(FGScopedFinding(
                code="SOURCE_VALIDATION_REVIEW",
                message=f"Source validation error ({target_domain}): {issue.message}",
                severity="warning",
                scope="REVIEW_REQUIRED",
                source_path=issue.source_path,
                source_scope=issue.scope_identity,
            ))
        else:
            findings.append(FGScopedFinding(
                code="SOURCE_VALIDATION_GLOBAL",
                message=_GLOBAL_VALIDATION_MESSAGE,
                severity="error",
                scope="GLOBAL_FATAL",
                source_path=issue.source_path,
                source_scope=issue.scope_identity,
            ))
    return tuple(dict.fromkeys(findings))
