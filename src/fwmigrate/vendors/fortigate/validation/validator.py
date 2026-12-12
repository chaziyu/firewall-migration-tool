from __future__ import annotations

from ipaddress import IPv4Interface, IPv4Network

from ..derived import (
    DerivedViews,
    build_derived_views,
)
from ..model.source import FGConfig
from ..extraction.coverage import build_typed_source_inventory
from ..relationships.references import (
    BrokenReference,
    DuplicateObject,
)

from .models import (
    ValidationIssue,
    ValidationResult,
    ValidationSeverity,
)
from .cli_constraints import validate_cli_constraints


_PUBLIC_MGMT_PROTOCOLS = frozenset({"http", "https", "ssh", "telnet"})
_CGNAT_NETWORK = IPv4Network("100.64.0.0/10")


def _is_public_ipv4(ip_value: str | None) -> bool:
    if not ip_value:
        return False
    parts = ip_value.split()
    if len(parts) not in {1, 2}:
        return False
    try:
        addr = IPv4Interface("/".join(parts)).ip
    except ValueError:
        return False
    return addr.is_global and not addr.is_private and addr not in _CGNAT_NETWORK


def validate_config(
    config: FGConfig,
    *,
    derived: DerivedViews | None = None,
) -> ValidationResult:
    """
    Validate extracted FortiGate source objects and derived views.

    Validation responsibilities:
        - duplicate migration-relevant source objects
        - broken source references
        - unresolved interface/VPN topology
        - service-normalization issues
        - NAT derivation issues
        - normalized policy-name collisions
        - VPN selector normalization issues

    Validation does not:
        - mutate FGConfig
        - mutate DerivedViews
        - apply FortiOS defaults
        - silently repair configuration
        - generate target-vendor configuration
    """

    if derived is None:
        derived = build_derived_views(
            config
        )

    issues: list[ValidationIssue] = validate_cli_constraints(config)

    for interface in config.interfaces:
        if interface.ip is not None:
            parts = interface.ip.split()
            try:
                if len(parts) not in {1, 2}:
                    raise ValueError("Unexpected address fields")
                IPv4Interface("/".join(parts))
            except ValueError:
                issues.append(ValidationIssue(
                    severity=ValidationSeverity.ERROR, domain="interface",
                    vdom=interface.vdom, object_name=interface.name, field="ip",
                    message="Explicit interface IPv4 address/mask is invalid; source value is preserved. Correct the source configuration before relying on this address.",
                ))
        if interface.vdom is None:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING, domain="interface",
                vdom=None, object_name=interface.name, field="vdom",
                message="Interface VDOM ownership is unresolved; source ownership is missing or explicitly unset.",
            ))
        exposed = sorted({
            proto.lower()
            for proto in (
                *interface.allowaccess,
                *(p for sec in interface.secondary_ips for p in sec.allowaccess),
            )
            if proto.lower() in _PUBLIC_MGMT_PROTOCOLS
        })
        if exposed and (
            (interface.role or "").strip().lower() == "wan"
            or _is_public_ipv4(interface.ip)
            or any(_is_public_ipv4(sec.ip) for sec in interface.secondary_ips)
        ):
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING,
                domain="interface",
                vdom=interface.vdom,
                object_name=interface.name,
                field="allowaccess",
                message=(
                    f"Public-facing interface {interface.name!r} exposes management access "
                    f"({', '.join(exposed)}); verify trusthosts or local-in-policy restrictions."
                ),
            ))

    for policy in config.policies:
        selectors = [key for key in ("match_vip", "match_vip_only", "ztna_status")
                     if getattr(policy, key) == "enable"]
        if selectors:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING, domain="policy", vdom=policy.vdom,
                object_name=policy.name or (str(policy.policy_id) if policy.policy_id is not None else None), field="policy_match",
                message=f"Migration review required for {', '.join(key.replace('_', '-') for key in selectors)}. "
                        "Verify target rule selection before deployment.",
            ))

    for tunnel in config.ipsec_phase1:
        if tunnel.mode_cfg == "enable" or tunnel.eap == "enable" or tunnel.authusrgrp:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING, domain="ipsec_phase1", vdom=tunnel.vdom,
                object_name=tunnel.name, field="remote_access",
                message="Migration review required for remote access. Verify authentication, client addressing and split routes on the target.",
            ))

    for source_path, objects in build_typed_source_inventory(config).items():
        for item in objects:
            for key in getattr(item.model, "raw_extra", {}):
                if key.startswith("unparsed_"):
                    issues.append(ValidationIssue(
                        severity=ValidationSeverity.WARNING, domain="source_value",
                        vdom=getattr(item.model, "vdom", item.identity[0]),
                        object_name=item.identity[2], field=key.removeprefix("unparsed_"),
                        message=f"Malformed primitive source value in {source_path}; complete evidence is retained in Source Inventory and raw_extra.",
                    ))

    # --------------------------------------------------------------
    # Reference index integrity
    # --------------------------------------------------------------

    for duplicate in derived.references.duplicates:
        issues.append(
            _duplicate_object_issue(
                duplicate
            )
        )

    for administrator in config.administrators:
        if not administrator.remote_group:
            continue
        scope = administrator.cli_vdom if administrator.cli_vdom is not None else "global"
        resolution = derived.administrator_remote_groups.get((scope, administrator.name))
        if resolution is not None and resolution.status == "missing":
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING,
                domain="administrator",
                vdom=scope,
                object_name=administrator.name,
                field="remote_group",
                message=(
                    f"Missing from source: administrator {administrator.name!r} references "
                    f"remote user group {administrator.remote_group!r}. The backup may be incomplete."
                ),
            ))

    # --------------------------------------------------------------
    # Broken references
    # --------------------------------------------------------------

    for broken in derived.broken_references:
        issues.append(
            _broken_reference_issue(
                broken
            )
        )

    # --------------------------------------------------------------
    # Interface topology
    # --------------------------------------------------------------

    for interface in derived.topology.interfaces:
        for message in interface.issues:
            issues.append(
                ValidationIssue(
                    severity=(
                        ValidationSeverity.WARNING
                    ),
                    domain="interface_topology",
                    vdom=interface.vdom,
                    object_name=interface.name,
                    field="interface",
                    message=message,
                )
            )

    # --------------------------------------------------------------
    # VPN topology
    # --------------------------------------------------------------

    for vpn in derived.topology.vpns:
        for message in vpn.issues:
            issues.append(
                ValidationIssue(
                    severity=(
                        ValidationSeverity.WARNING
                    ),
                    domain="vpn_topology",
                    vdom=vpn.vdom,
                    object_name=vpn.name,
                    field="interface",
                    message=message,
                )
            )

    # --------------------------------------------------------------
    # Service transformation
    # --------------------------------------------------------------

    for issue in derived.services.issues:
        issues.append(
            ValidationIssue(
                severity=(
                    ValidationSeverity.WARNING
                ),
                domain="service",
                vdom=issue.vdom,
                object_name=issue.service,
                field=None,
                message=issue.message,
            )
        )

    # --------------------------------------------------------------
    # NAT transformation
    # --------------------------------------------------------------

    for nat in derived.nat:
        object_name = (
            nat.policy_name
            or (
                str(nat.policy_id)
                if nat.policy_id is not None
                else None
            )
        )

        for message in nat.issues:
            issues.append(
                ValidationIssue(
                    severity=(
                        ValidationSeverity.WARNING
                    ),
                    domain="nat",
                    vdom=nat.vdom,
                    object_name=object_name,
                    field="nat",
                    message=message,
                )
            )

    # --------------------------------------------------------------
    # Load-balancing VIP backends
    # --------------------------------------------------------------

    for vip in config.vips:
        if (vip.type or "").lower() not in {
            "load-balance",
            "server-load-balance",
        }:
            continue

        usable_backends = sum(
            bool((backend.ip or "").strip() or (backend.address or "").strip())
            for backend in vip.realservers
        )
        if usable_backends > 0:
            continue

        issues.append(
            ValidationIssue(
                severity=ValidationSeverity.WARNING,
                domain="vip",
                vdom=vip.vdom,
                object_name=vip.name,
                field="realservers",
                message=(
                    "Load-balancing VIP has no configured real-server "
                    "backend with an IP or address."
                ),
            )
        )

    # --------------------------------------------------------------
    # VPN Phase-2 selector transformation
    # --------------------------------------------------------------

    for issue in derived.vpn.issues:
        issues.append(
            ValidationIssue(
                severity=(
                    ValidationSeverity.WARNING
                ),
                domain="vpn_phase2",
                vdom=issue.vdom,
                object_name=issue.phase2,
                field=issue.selector,
                message=issue.message,
            )
        )

    return ValidationResult(
        issues=_deduplicate_issues(
            issues
        )
    )


def _duplicate_object_issue(
    duplicate: DuplicateObject,
) -> ValidationIssue:
    return ValidationIssue(
        severity=ValidationSeverity.ERROR,
        domain=duplicate.kind.value,
        vdom=duplicate.vdom,
        object_name=duplicate.name,
        field="name",
        message=(
            "Multiple explicit objects with this name were extracted in "
            "the same VDOM and object type; source identity is ambiguous."
        ),
    )


def _broken_reference_issue(
    broken: BrokenReference,
) -> ValidationIssue:
    expected = ", ".join(
        kind.value
        for kind in broken.expected_kinds
    )

    return ValidationIssue(
        severity=ValidationSeverity.ERROR,
        domain=broken.source_kind,
        vdom=broken.source_vdom,
        object_name=broken.source_name,
        field=broken.source_field,
        message=(
            f"Reference {broken.reference!r} "
            "could not be resolved in the same "
            f"VDOM. Expected: {expected}."
        ),
    )


def _deduplicate_issues(
    issues: list[ValidationIssue],
) -> list[ValidationIssue]:
    """
    Remove duplicate diagnostics while preserving deterministic order.

    Some failures can be discovered through more than one derived path.
    """

    result: list[ValidationIssue] = []

    seen: set[
        tuple[
            ValidationSeverity,
            str,
            str,
            str | None,
            str | None,
            str,
        ]
    ] = set()

    for issue in issues:
        key = (
            issue.severity,
            issue.domain,
            issue.vdom,
            issue.object_name,
            issue.field,
            issue.message,
        )

        if key in seen:
            continue

        seen.add(key)
        result.append(issue)

    return result
