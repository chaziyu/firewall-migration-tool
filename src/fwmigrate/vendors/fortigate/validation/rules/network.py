from __future__ import annotations

from ...model.config import FortiGateConfig
from ...derived import DerivedViews
from ..models import FindingCode, ValidationEvidence, ValidationFinding, ValidationSeverity
from ipaddress import IPv4Interface, IPv4Network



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



def validate_interface_source(config: FortiGateConfig, derived: DerivedViews):
    for interface in config.network.interfaces:
        if interface.ip is not None:
            parts = interface.ip.split()
            try:
                if len(parts) not in {1, 2}:
                    raise ValueError("Unexpected address fields")
                IPv4Interface("/".join(parts))
            except ValueError:
                yield ValidationFinding(FindingCode.INTERFACE_IP,
                    severity=ValidationSeverity.ERROR, domain="interface",
                    vdom=interface.vdom, object_name=interface.name, field="ip",
                    message="Explicit interface IPv4 address/mask is invalid; source value is preserved. Correct the source configuration before relying on this address.", evidence=ValidationEvidence(source_scope=interface.source_scope, native_field='ip'))
        if interface.vdom is None:
            yield ValidationFinding(FindingCode.INTERFACE_SCOPE,
                severity=ValidationSeverity.WARNING, domain="interface",
                vdom=None, object_name=interface.name, field="vdom",
                message="Interface VDOM ownership is unresolved; source ownership is missing or explicitly unset.", evidence=ValidationEvidence(source_scope=interface.source_scope, native_field='vdom'))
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
            yield ValidationFinding(FindingCode.INTERFACE_EXPOSURE,
                severity=ValidationSeverity.WARNING,
                domain="interface",
                vdom=interface.vdom,
                object_name=interface.name,
                field="allowaccess",
                message=(
                    f"Public-facing interface {interface.name!r} exposes management access "
                    f"({', '.join(exposed)}); verify trusthosts or local-in-policy restrictions."
                ), evidence=ValidationEvidence(source_scope=interface.source_scope, native_field='allowaccess'))


def validate_interface_topology(config: FortiGateConfig, derived: DerivedViews):
    for interface in derived.topology.interfaces:
        for message in interface.issues:
            yield ValidationFinding(FindingCode.INTERFACE_TOPOLOGY,
                    severity=(
                        ValidationSeverity.WARNING
                    ),
                    domain="interface_topology",
                    vdom=interface.vdom,
                    object_name=interface.name,
                    field="interface",
                    message=message, evidence=ValidationEvidence(native_field='interface'))


def validate_fortilink(config: FortiGateConfig, derived: DerivedViews):
    if derived.topology_context is None:
        raise ValueError("FortiGate derived views lack a topology context")
    for fact in derived.fortilink_evidence:
        entry = fact.entry
        matching_interfaces = fact.matching_interfaces
        if len(matching_interfaces) != 1:
            if len(matching_interfaces) > 1 and any(
                (item.fortilink or "").casefold() == "enable"
                and (item.fortilink_split_interface or "").casefold() == "enable"
                for item in matching_interfaces
            ):
                yield ValidationFinding(FindingCode.FORTILINK_IDENTITY,
                    severity=ValidationSeverity.WARNING, domain="interface_topology",
                    vdom=entry.vdom, object_name=entry.name, field="fortilink-split-interface",
                    message=("[FG-FORTILINK-INTERFACE-IDENTITY-AMBIGUOUS] config system interface: "
                             "duplicate source identities prevent version-aware split validation; no interface definition was selected."), evidence=ValidationEvidence(native_field='fortilink-split-interface'))
            continue
        interface = matching_interfaces[0]
        if interface is None:
            continue
        if interface.min_links is not None and interface.members and interface.min_links > len(interface.members):
            yield ValidationFinding(FindingCode.LAG_MIN_LINKS,
                severity=ValidationSeverity.WARNING, domain="interface_topology",
                vdom=entry.vdom, object_name=entry.name, field="min-links",
                message=(f"[FG-LAG-MIN-LINKS-EXCEEDS-MEMBERS] config system interface: min-links {interface.min_links} "
                         f"exceeds {len(interface.members)} explicitly configured members."), evidence=ValidationEvidence(source_scope=interface.source_scope, native_field='min-links'))
        if (interface.fortilink or "").casefold() != "enable":
            continue
        split = fact.split
        if split == "disable":
            continue
        if split != "enable":
            yield ValidationFinding(FindingCode.FORTILINK_SPLIT_UNKNOWN,
                severity=ValidationSeverity.WARNING, domain="interface_topology",
                vdom=entry.vdom, object_name=entry.name, field="fortilink-split-interface",
                message=("[FG-FORTILINK-SPLIT-UNKNOWN] config system interface: FortiLink is explicitly enabled, "
                         "but split-interface is unset or unknown; split topology and port-count rule were not inferred."), evidence=ValidationEvidence(source_scope=interface.source_scope, native_field='fortilink-split-interface'))
            continue
        if not fact.version_known:
            yield ValidationFinding(FindingCode.FORTILINK_VERSION,
                severity=ValidationSeverity.WARNING, domain="interface_topology",
                vdom=entry.vdom, object_name=entry.name, field="fortilink-split-interface",
                message=("[FG-FORTILINK-SPLIT-VERSION-UNKNOWN] config system interface: explicit split-interface "
                         "is enabled, but the source FortiOS version is unavailable or outside the verified 7.2/7.4/7.6 releases."), evidence=ValidationEvidence(source_scope=interface.source_scope, native_field='fortilink-split-interface', version=derived.topology.fortios_version))
            continue
        if (interface.type or "").casefold() != "aggregate":
            yield ValidationFinding(FindingCode.FORTILINK_TYPE,
                severity=ValidationSeverity.WARNING, domain="interface_topology",
                vdom=entry.vdom, object_name=entry.name, field="fortilink-split-interface",
                message=("[FG-FORTILINK-SPLIT-NONAGGREGATE] config system interface: split-interface is explicitly "
                         "enabled on a non-aggregate FortiLink; review the platform-specific configuration."), evidence=ValidationEvidence(source_scope=interface.source_scope, native_field='fortilink-split-interface'))
            continue
        member_names = tuple(interface.members)
        if len(set(member_names)) != len(member_names) or len(member_names) != 2:
            yield ValidationFinding(FindingCode.FORTILINK_COUNT,
                severity=ValidationSeverity.WARNING, domain="interface_topology",
                vdom=entry.vdom, object_name=entry.name, field="fortilink-split-interface",
                message=(f"[FG-FORTILINK-SPLIT-MEMBER-COUNT] config system interface: enabled classic split "
                         f"FortiLink has {len(member_names)} configured aggregate members; the verified topology requires exactly two distinct physical members. "
                         "This is a configuration review finding, not an operational link-state claim."), evidence=ValidationEvidence(source_scope=interface.source_scope, native_field='fortilink-split-interface'))
        nonphysical = fact.nonphysical_members
        if nonphysical:
            yield ValidationFinding(FindingCode.FORTILINK_MEMBER,
                severity=ValidationSeverity.WARNING, domain="interface_topology",
                vdom=entry.vdom, object_name=entry.name, field="member",
                message=(f"[FG-FORTILINK-SPLIT-MEMBER-UNRESOLVED] config system interface: split members "
                         f"{', '.join(repr(name) for name in nonphysical)} are missing, ambiguous, or not explicitly physical in VDOM {entry.vdom!r}; "
                         "no physical ports were inferred."), evidence=ValidationEvidence(source_scope=interface.source_scope, native_field='member'))
