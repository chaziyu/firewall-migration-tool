from __future__ import annotations

from ...model.config import FortiGateConfig
from ...derived import DerivedViews
from ..models import FindingCode, ValidationEvidence, ValidationFinding, ValidationIssue, ValidationSeverity, make_finding
from ipaddress import IPv4Interface, IPv4Network
from ...relationships.references import ReferenceKind
from ...relationships.topology.context import build_topology_context
from ...transform.contracts import EvidenceOrigin
from ...transform.effective_values.resolver import classify_source_field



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



def validate_interface_source(config: FortiGateConfig, derived: DerivedViews, issues: list[ValidationFinding]) -> None:
    for interface in config.network.interfaces:
        if interface.ip is not None:
            parts = interface.ip.split()
            try:
                if len(parts) not in {1, 2}:
                    raise ValueError("Unexpected address fields")
                IPv4Interface("/".join(parts))
            except ValueError:
                issues.append(make_finding(FindingCode.INTERFACE_IP, ValidationIssue(
                    severity=ValidationSeverity.ERROR, domain="interface",
                    vdom=interface.vdom, object_name=interface.name, field="ip",
                    message="Explicit interface IPv4 address/mask is invalid; source value is preserved. Correct the source configuration before relying on this address.",
                ), evidence=ValidationEvidence(source_scope=interface.source_scope, native_field='ip')))
        if interface.vdom is None:
            issues.append(make_finding(FindingCode.INTERFACE_SCOPE, ValidationIssue(
                severity=ValidationSeverity.WARNING, domain="interface",
                vdom=None, object_name=interface.name, field="vdom",
                message="Interface VDOM ownership is unresolved; source ownership is missing or explicitly unset.",
            ), evidence=ValidationEvidence(source_scope=interface.source_scope, native_field='vdom')))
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
            issues.append(make_finding(FindingCode.INTERFACE_EXPOSURE, ValidationIssue(
                severity=ValidationSeverity.WARNING,
                domain="interface",
                vdom=interface.vdom,
                object_name=interface.name,
                field="allowaccess",
                message=(
                    f"Public-facing interface {interface.name!r} exposes management access "
                    f"({', '.join(exposed)}); verify trusthosts or local-in-policy restrictions."
                ),
            ), evidence=ValidationEvidence(source_scope=interface.source_scope, native_field='allowaccess')))


def validate_interface_topology(config: FortiGateConfig, derived: DerivedViews, issues: list[ValidationFinding]) -> None:
    for interface in derived.topology.interfaces:
        for message in interface.issues:
            issues.append(
                make_finding(FindingCode.INTERFACE_TOPOLOGY, ValidationIssue(
                    severity=(
                        ValidationSeverity.WARNING
                    ),
                    domain="interface_topology",
                    vdom=interface.vdom,
                    object_name=interface.name,
                    field="interface",
                    message=message,
                ), evidence=ValidationEvidence(native_field='interface'))
            )


def validate_fortilink(config: FortiGateConfig, derived: DerivedViews, issues: list[ValidationFinding]) -> None:
    topology_context = derived.topology_context or build_topology_context(config)
    version_parts = tuple(
        int(part) for part in (derived.topology.fortios_version or "").split(".")[:2]
        if part.isdigit()
    )
    split_rule_version_known = version_parts in {(7, 2), (7, 4), (7, 6)}
    for entry in derived.topology.interfaces:
        matching_interfaces = topology_context.interfaces_by_scope_name.get((entry.vdom, entry.name), ())
        if len(matching_interfaces) != 1:
            if len(matching_interfaces) > 1 and any(
                (item.fortilink or "").casefold() == "enable"
                and (item.fortilink_split_interface or "").casefold() == "enable"
                for item in matching_interfaces
            ):
                issues.append(make_finding(FindingCode.FORTILINK_IDENTITY, ValidationIssue(
                    severity=ValidationSeverity.WARNING, domain="interface_topology",
                    vdom=entry.vdom, object_name=entry.name, field="fortilink-split-interface",
                    message=("[FG-FORTILINK-INTERFACE-IDENTITY-AMBIGUOUS] config system interface: "
                             "duplicate source identities prevent version-aware split validation; no interface definition was selected."),
                ), evidence=ValidationEvidence(native_field='fortilink-split-interface')))
            continue
        interface = matching_interfaces[0]
        if interface is None:
            continue
        if interface.min_links is not None and interface.members and interface.min_links > len(interface.members):
            issues.append(make_finding(FindingCode.LAG_MIN_LINKS, ValidationIssue(
                severity=ValidationSeverity.WARNING, domain="interface_topology",
                vdom=entry.vdom, object_name=entry.name, field="min-links",
                message=(f"[FG-LAG-MIN-LINKS-EXCEEDS-MEMBERS] config system interface: min-links {interface.min_links} "
                         f"exceeds {len(interface.members)} explicitly configured members."),
            ), evidence=ValidationEvidence(source_scope=interface.source_scope, native_field='min-links')))
        if (interface.fortilink or "").casefold() != "enable":
            continue
        split = (interface.fortilink_split_interface or "").casefold()
        split_evidence = (
            classify_source_field(
                interface,
                "fortilink_split_interface",
                kind="interface",
                version=derived.topology.fortios_version,
            )
            if not split
            else None
        )
        # FortiOS 7.2 CLI reference: the omitted split-interface default is enable
        # on aggregate FortiLink interfaces. Never infer over explicit unset,
        # malformed raw_extra, or other releases.
        if (
            not split
            and version_parts == (7, 2)
            and (interface.type or "").casefold() == "aggregate"
            and split_evidence is not None
            and split_evidence.origin not in {EvidenceOrigin.UNSET, EvidenceOrigin.MALFORMED}
            and getattr(derived.topology, "source_completeness", None) != "partial"
        ):
            split = "enable"
        if split == "disable":
            continue
        if split != "enable":
            issues.append(make_finding(FindingCode.FORTILINK_SPLIT_UNKNOWN, ValidationIssue(
                severity=ValidationSeverity.WARNING, domain="interface_topology",
                vdom=entry.vdom, object_name=entry.name, field="fortilink-split-interface",
                message=("[FG-FORTILINK-SPLIT-UNKNOWN] config system interface: FortiLink is explicitly enabled, "
                         "but split-interface is unset or unknown; split topology and port-count rule were not inferred."),
            ), evidence=ValidationEvidence(source_scope=interface.source_scope, native_field='fortilink-split-interface')))
            continue
        if not split_rule_version_known:
            issues.append(make_finding(FindingCode.FORTILINK_VERSION, ValidationIssue(
                severity=ValidationSeverity.WARNING, domain="interface_topology",
                vdom=entry.vdom, object_name=entry.name, field="fortilink-split-interface",
                message=("[FG-FORTILINK-SPLIT-VERSION-UNKNOWN] config system interface: explicit split-interface "
                         "is enabled, but the source FortiOS version is unavailable or outside the verified 7.2/7.4/7.6 releases."),
            ), evidence=ValidationEvidence(source_scope=interface.source_scope, native_field='fortilink-split-interface', version=derived.topology.fortios_version)))
            continue
        if (interface.type or "").casefold() != "aggregate":
            issues.append(make_finding(FindingCode.FORTILINK_TYPE, ValidationIssue(
                severity=ValidationSeverity.WARNING, domain="interface_topology",
                vdom=entry.vdom, object_name=entry.name, field="fortilink-split-interface",
                message=("[FG-FORTILINK-SPLIT-NONAGGREGATE] config system interface: split-interface is explicitly "
                         "enabled on a non-aggregate FortiLink; review the platform-specific configuration."),
            ), evidence=ValidationEvidence(source_scope=interface.source_scope, native_field='fortilink-split-interface')))
            continue
        member_names = tuple(interface.members)
        if len(set(member_names)) != len(member_names) or len(member_names) != 2:
            issues.append(make_finding(FindingCode.FORTILINK_COUNT, ValidationIssue(
                severity=ValidationSeverity.WARNING, domain="interface_topology",
                vdom=entry.vdom, object_name=entry.name, field="fortilink-split-interface",
                message=(f"[FG-FORTILINK-SPLIT-MEMBER-COUNT] config system interface: enabled classic split "
                         f"FortiLink has {len(member_names)} configured aggregate members; the verified topology requires exactly two distinct physical members. "
                         "This is a configuration review finding, not an operational link-state claim."),
            ), evidence=ValidationEvidence(source_scope=interface.source_scope, native_field='fortilink-split-interface')))
        nonphysical = []
        for member_name in member_names:
            member = derived.references.get(ReferenceKind.INTERFACE, vdom=entry.vdom, name=member_name)
            if member is None or (member.type or "").casefold() not in {"physical", "ethernet"} or member.interface or member.members:
                nonphysical.append(member_name)
        if nonphysical:
            issues.append(make_finding(FindingCode.FORTILINK_MEMBER, ValidationIssue(
                severity=ValidationSeverity.WARNING, domain="interface_topology",
                vdom=entry.vdom, object_name=entry.name, field="member",
                message=(f"[FG-FORTILINK-SPLIT-MEMBER-UNRESOLVED] config system interface: split members "
                         f"{', '.join(repr(name) for name in nonphysical)} are missing, ambiguous, or not explicitly physical in VDOM {entry.vdom!r}; "
                         "no physical ports were inferred."),
            ), evidence=ValidationEvidence(source_scope=interface.source_scope, native_field='member')))
