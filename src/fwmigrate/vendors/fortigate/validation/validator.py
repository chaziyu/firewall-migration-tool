from __future__ import annotations

from ipaddress import IPv4Interface, IPv4Network

from fwmigrate.vendors.fortigate.transform.address_families import ipv4_vips
from ..derived import (
    DerivedViews,
    build_derived_views,
)
from ..model.network.interface import FGInterface
from ..model.config import FortiGateConfig
from ..extraction.coverage import build_typed_source_inventory, build_typed_source_identity_index
from ..relationships.references import (
    BrokenReference,
    DuplicateObject,
    ReferenceKind,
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
    config: FortiGateConfig,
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
        - mutate FortiGateConfig
        - mutate DerivedViews
        - mutate source values when evaluating documented FortiOS defaults
        - silently repair configuration
        - generate target-vendor configuration
    """

    if derived is None:
        derived = build_derived_views(
            config
        )

    issues: list[ValidationIssue] = validate_cli_constraints(config)

    for interface in config.network.interfaces:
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

    for policy in config.firewall.firewall_policies:
        selectors = [key for key in ("match_vip", "match_vip_only", "ztna_status")
                     if getattr(policy, key) == "enable"]
        if selectors:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.INFO, domain="policy", vdom=policy.vdom,
                object_name=policy.name or (str(policy.policy_id) if policy.policy_id is not None else None), field="policy_match",
                message=f"Migration review required for {', '.join(key.replace('_', '-') for key in selectors)}. "
                        "Verify target rule selection before deployment.",
            ))

    for tunnel in config.vpn.ipsec_phase1:
        if tunnel.mode_cfg == "enable" or tunnel.eap == "enable" or tunnel.authusrgrp:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.INFO, domain="ipsec_phase1", vdom=tunnel.vdom,
                object_name=tunnel.name, field="remote_access",
                message="Migration review required for remote access. Verify authentication, client addressing and split routes on the target.",
            ))

    typed_inventory = build_typed_source_inventory(config)
    for identity, candidates in build_typed_source_identity_index(typed_inventory).items():
        if len(candidates) > 1:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING, domain="source_identity",
                vdom=identity.scope.vdom, object_name=identity.object_name,
                field=identity.source_path,
                message="Multiple typed objects share this source identity; coverage is unverified.",
            ))
    for source_path, objects in typed_inventory.items():
        for item in objects:
            for key in getattr(item.model, "raw_extra", {}):
                if key.startswith("unparsed_"):
                    issues.append(ValidationIssue(
                        severity=ValidationSeverity.WARNING, domain="source_value",
                        vdom=item.identity.scope.vdom,
                        object_name=item.identity.object_name, field=key.removeprefix("unparsed_"),
                        message=f"Malformed primitive source value in {source_path}; complete evidence is retained in Source Inventory and raw_extra.",
                    ))

    # --------------------------------------------------------------
    # Reference index integrity
    # --------------------------------------------------------------

    for duplicate in derived.references.iter_duplicates():
        issues.append(
            _duplicate_object_issue(
                duplicate
            )
        )

    for administrator in config.system.administrators:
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

    for finding in derived.managed_switch_topology.findings:
        issues.append(ValidationIssue(
            severity=ValidationSeverity.WARNING,
            domain="managed_switch_topology",
            vdom=finding.vdom,
            object_name=f"{finding.switch_id}/{finding.port_name}",
            field=finding.field,
            message=f"[{finding.code}] {finding.message}",
        ))

    interfaces_by_identity: dict[tuple[str | None, str], list[FGInterface]] = {}
    for item in config.network.interfaces:
        interfaces_by_identity.setdefault((item.vdom, item.name), []).append(item)
    version_parts = tuple(
        int(part) for part in (derived.topology.fortios_version or "").split(".")[:2]
        if part.isdigit()
    )
    split_rule_version_known = version_parts in {(7, 2), (7, 4), (7, 6)}
    for entry in derived.topology.interfaces:
        matching_interfaces = interfaces_by_identity.get((entry.vdom, entry.name), [])
        if len(matching_interfaces) != 1:
            if len(matching_interfaces) > 1 and any(
                (item.fortilink or "").casefold() == "enable"
                and (item.fortilink_split_interface or "").casefold() == "enable"
                for item in matching_interfaces
            ):
                issues.append(ValidationIssue(
                    severity=ValidationSeverity.WARNING, domain="interface_topology",
                    vdom=entry.vdom, object_name=entry.name, field="fortilink-split-interface",
                    message=("[FG-FORTILINK-INTERFACE-IDENTITY-AMBIGUOUS] config system interface: "
                             "duplicate source identities prevent version-aware split validation; no interface definition was selected."),
                ))
            continue
        interface = matching_interfaces[0]
        if interface is None:
            continue
        if interface.min_links is not None and interface.members and interface.min_links > len(interface.members):
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING, domain="interface_topology",
                vdom=entry.vdom, object_name=entry.name, field="min-links",
                message=(f"[FG-LAG-MIN-LINKS-EXCEEDS-MEMBERS] config system interface: min-links {interface.min_links} "
                         f"exceeds {len(interface.members)} explicitly configured members."),
            ))
        if (interface.fortilink or "").casefold() != "enable":
            continue
        split = (interface.fortilink_split_interface or "").casefold()
        # FortiOS 7.2 CLI reference: the omitted split-interface default is enable.
        # Preserve explicit settings and do not guess defaults for other releases.
        if not split and version_parts == (7, 2) and (interface.type or "").casefold() == "aggregate":
            split = "enable"
        if split == "disable":
            continue
        if split != "enable":
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING, domain="interface_topology",
                vdom=entry.vdom, object_name=entry.name, field="fortilink-split-interface",
                message=("[FG-FORTILINK-SPLIT-UNKNOWN] config system interface: FortiLink is explicitly enabled, "
                         "but split-interface is unset or unknown; split topology and port-count rule were not inferred."),
            ))
            continue
        if not split_rule_version_known:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING, domain="interface_topology",
                vdom=entry.vdom, object_name=entry.name, field="fortilink-split-interface",
                message=("[FG-FORTILINK-SPLIT-VERSION-UNKNOWN] config system interface: explicit split-interface "
                         "is enabled, but the source FortiOS version is unavailable or outside the verified 7.2/7.4/7.6 releases."),
            ))
            continue
        if (interface.type or "").casefold() != "aggregate":
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING, domain="interface_topology",
                vdom=entry.vdom, object_name=entry.name, field="fortilink-split-interface",
                message=("[FG-FORTILINK-SPLIT-NONAGGREGATE] config system interface: split-interface is explicitly "
                         "enabled on a non-aggregate FortiLink; review the platform-specific configuration."),
            ))
            continue
        member_names = tuple(interface.members)
        if len(set(member_names)) != len(member_names) or len(member_names) != 2:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING, domain="interface_topology",
                vdom=entry.vdom, object_name=entry.name, field="fortilink-split-interface",
                message=(f"[FG-FORTILINK-SPLIT-MEMBER-COUNT] config system interface: enabled classic split "
                         f"FortiLink has {len(member_names)} configured aggregate members; the verified topology requires exactly two distinct physical members. "
                         "This is a configuration review finding, not an operational link-state claim."),
            ))
        nonphysical = []
        for member_name in member_names:
            member = derived.references.get(ReferenceKind.INTERFACE, vdom=entry.vdom, name=member_name)
            if member is None or (member.type or "").casefold() not in {"physical", "ethernet"} or member.interface or member.members:
                nonphysical.append(member_name)
        if nonphysical:
            issues.append(ValidationIssue(
                severity=ValidationSeverity.WARNING, domain="interface_topology",
                vdom=entry.vdom, object_name=entry.name, field="member",
                message=(f"[FG-FORTILINK-SPLIT-MEMBER-UNRESOLVED] config system interface: split members "
                         f"{', '.join(repr(name) for name in nonphysical)} are missing, ambiguous, or not explicitly physical in VDOM {entry.vdom!r}; "
                         "no physical ports were inferred."),
            ))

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
            # Runtime path selection is not a configuration error. Retain the
            # derived NAT issue for migration planning and translation evidence.
            if nat.translation_type == "interface_address" and (
                message == "Multiple possible outgoing interfaces exist; interface-address NAT is runtime-path dependent."
                or ("uses dynamic addressing mode" in message and "runtime-dependent" in message)
                or ("is non-specific" in message and "runtime egress path" in message)
            ):
                continue
            issues.append(
                ValidationIssue(
                    severity=(ValidationSeverity.INFO if message == "Source firewall policy is explicitly disabled; activating its NAT is unsafe." else ValidationSeverity.WARNING),
                    domain="nat",
                    vdom=nat.vdom,
                    object_name=object_name,
                    field="nat",
                    message=("Migration consideration: source policy is disabled; keep its NAT inactive on the target." if message == "Source firewall policy is explicitly disabled; activating its NAT is unsafe." else "Modeling limitation: " + message if "unsupported translation-affecting settings" in message else message),
                )
            )

    # --------------------------------------------------------------
    # Load-balancing VIP backends
    # --------------------------------------------------------------

    for vip in ipv4_vips(config):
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

    if broken.resolution_status != "Missing":
        return ValidationIssue(
            severity=ValidationSeverity.WARNING,
            domain=broken.source_kind,
            vdom=broken.source_vdom,
            object_name=broken.source_name,
            field=broken.source_field,
            message=f"Reference {broken.reference!r}: {broken.resolution_status}. Expected: {expected}.",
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
