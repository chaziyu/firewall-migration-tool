from __future__ import annotations

from dataclasses import dataclass
from dataclasses import replace
from ipaddress import ip_address, ip_interface

from ..model.network.interface import FGInterface
from ..model.nat.ip_pool import FGIPPool
from ..model.config import FortiGateConfig
from ..relationships.references.scope import owned_vdom
from ..model.network.zone import FGZone

from ..relationships.topology.sdwan import build_sdwan_settings_index, resolve_sdwan_member_zone
from ..relationships.topology.context import TopologyBuildContext
from ..relationships.references import (
    ReferenceIndex,
    ReferenceKind,
    build_reference_index,
)


@dataclass(frozen=True, slots=True)
class NormalizedSourceNAT:
    vdom: str

    policy_id: int | None
    policy_name: str | None

    translation_type: str

    # Preserve FortiGate pool reference names.
    pool_names: tuple[str, ...]

    # Interface or pool addresses/ranges.
    translated_addresses: tuple[
        str,
        ...
    ]

    egress_interfaces: tuple[
        str,
        ...
    ]

    issues: tuple[
        str,
        ...
    ]
    policy_disabled: bool = False
    pool_types: tuple[str | None, ...] = ()
    fixedport: str | None = None
    port_preserve: str | None = None
    # Report-only candidates: never use these as deterministic migration addresses.
    interface_address_candidates: tuple[str, ...] = ()
    applicability: str = "Mode unverified"

    @property
    def source_address_display(self) -> str:
        if self.translation_type == "interface_address":
            return "; ".join(self.interface_address_candidates) or "Egress IP (runtime-dependent)"
        return ", ".join(self.translated_addresses) or "Not resolved"


@dataclass(frozen=True, slots=True)
class NormalizedCentralSNAT:
    vdom: str | None
    policy_id: int | None
    source_order: int
    translation_type: str | None
    pool_names: tuple[str, ...]
    original_port: str | None
    translated_port: str | None
    port_preserve: str | None
    issues: tuple[str, ...]
    applicability: str = "Mode unverified"


def nat_modes(config, effective_values=()):
    """Resolve VDOM settings using explicit values and documented defaults."""
    defaults = {(item.vdom, item.field): item.value for item in effective_values
                if item.kind == "system_settings"}
    grouped = {}
    for row in config.system.system_settings:
        if (scope := owned_vdom(row)) is not None:
            grouped.setdefault(scope, []).append(row)
    modes = {}
    for scope, rows in grouped.items():
        if len(rows) != 1:
            continue
        row = rows[0]
        ngfw_mode = row.ngfw_mode if row.ngfw_mode is not None else defaults.get((scope, "ngfw_mode"))
        central_nat = row.central_nat if row.central_nat is not None else defaults.get((scope, "central_nat"))
        if ngfw_mode == "policy-based":
            modes[scope] = "Central NAT"
        elif central_nat == "enable" and ngfw_mode in {None, "profile-based"}:
            modes[scope] = "Central NAT"
        elif central_nat == "disable" and ngfw_mode == "profile-based":
            modes[scope] = "Policy NAT"
    return modes


def transform_central_nat(config, *, effective_values=()):
    result = []
    modes = nat_modes(config, effective_values)
    for order, rule in enumerate(config.nat.central_snat_rules):
        issues = []
        if rule.raw_extra:
            issues.append("Central SNAT has unsupported source settings.")
        if rule.status not in {"enable", "disable"} or rule.type not in {"ipv4", "ipv6"}:
            issues.append("Central SNAT requires explicit state and address family.")
        if rule.policy_id is None or rule.policy_id <= 0:
            issues.append("Central SNAT identity is missing or dynamically allocated.")
        translation = "no_nat" if rule.nat == "disable" else None
        if rule.nat == "enable" and rule.type == "ipv4":
            translation = "ip_pool" if rule.nat_ippool else "interface_address"
        if translation is None:
            issues.append("Central SNAT translation mode is not explicit or supported.")
        mode = modes.get(owned_vdom(rule))
        applicability = ("Inactive: policy NAT mode" if mode == "Policy NAT" else
                         "Disabled" if rule.status == "disable" else
                         "Applicable" if mode == "Central NAT" else "Mode unverified")
        result.append(NormalizedCentralSNAT(rule.vdom, rule.policy_id, order, translation,
                      tuple(rule.nat_ippool or ()), rule.orig_port, rule.nat_port,
                      rule.port_preserve, tuple(issues), applicability))
    return tuple(result)


@dataclass(frozen=True, slots=True)
class _InterfaceAddressResult:
    address: str | None
    issue: str | None


def transform_nat(
    config: FortiGateConfig,
    *,
    references: ReferenceIndex | None = None,
    effective_values=(),
    topology_context: TopologyBuildContext | None = None,
) -> list[NormalizedSourceNAT]:
    references = (
        references
        or build_reference_index(config)
    )
    sdwan_zone_interfaces = _sdwan_zone_interface_index(config, topology_context)
    modes = nat_modes(config, effective_values)
    central_scopes = {owned_vdom(row) for row in config.nat.central_snat_rules if owned_vdom(row) is not None}
    pool_type_defaults = {}
    for entry in effective_values:
        if entry.kind == "ip_pool" and entry.field == "type":
            pool_type_defaults.setdefault((entry.vdom, entry.name), entry.value)

    result: list[
        NormalizedSourceNAT
    ] = []

    for policy in config.firewall.firewall_policies:
        nat64 = _enabled(policy.nat64)
        ordinary_nat = _enabled(policy.nat)
        nat46 = _enabled(policy.nat46)
        ipsec_nat = (
            _enabled(policy.natinbound)
            or _enabled(policy.natoutbound)
            or policy.natip is not None
        )
        if not (nat64 or ordinary_nat or nat46 or ipsec_nat):
            continue

        if nat46 or ipsec_nat:
            special_modes = [
                name for enabled, name in (
                    (ordinary_nat, "nat"), (nat64, "nat64"),
                    (nat46, "nat46"), (ipsec_nat, "IPsec NAT controls"),
                ) if enabled
            ]
            result.append(NormalizedSourceNAT(
                vdom=policy.vdom,
                fixedport=policy.fixedport, port_preserve=policy.port_preserve,
                policy_id=policy.policy_id,
                policy_name=policy.name,
                translation_type="unsupported_" + "_".join(name.lower().replace(" ", "_") for name in special_modes),
                pool_names=tuple(policy.poolname6 or ()) if nat46 else tuple(policy.poolname or ()),
                translated_addresses=(),
                egress_interfaces=tuple(policy.dstintf or ()),
                issues=(f"FortiGate {', '.join(special_modes)} translation requires manual review; no PAN-OS NAT was inferred.",),
                policy_disabled=_explicitly_disabled(policy.status),
                applicability="Disabled" if _explicitly_disabled(policy.status) else "Review required",
            ))
            continue

        if ordinary_nat:
            if _explicitly_disabled(policy.ippool):
                nat = _interface_nat(policy, references, sdwan_zone_interfaces)
                if policy.poolname:
                    nat = replace(nat, issues=(*nat.issues, "IP pool references are inactive because ippool is disabled; review retained pool settings."))
            elif _enabled(policy.ippool) or policy.poolname:
                nat = _pool_nat(policy, references, pool_type_defaults=pool_type_defaults)
                if policy.poolname and not _enabled(policy.ippool):
                    nat = replace(nat, issues=(*nat.issues, "IP pool activation is not explicitly verified."))
            else:
                nat = _interface_nat(policy, references, sdwan_zone_interfaces)
            scope = owned_vdom(policy)
            mode = modes.get(scope)
            if mode == "Central NAT":
                nat = replace(nat, applicability="Inactive: central NAT mode", issues=(*nat.issues, "Policy-based IPv4 SNAT is ignored in central NAT mode."))
            elif mode == "Policy NAT":
                nat = replace(nat, applicability="Applicable")
            elif scope in central_scopes:
                nat = replace(nat, issues=(*nat.issues, "Central SNAT is configured but effective NAT mode is unverified."))
            if policy.action == "deny":
                nat = replace(nat, applicability="Inactive: deny policy", issues=(*nat.issues, "Deny policy does not perform source NAT."))
            if _explicitly_disabled(policy.status):
                nat = replace(nat, issues=(*nat.issues,
                    "Source firewall policy is explicitly disabled; activating its NAT is unsafe."),
                    policy_disabled=True, applicability="Disabled")
            result.append(nat)

        if nat64:
            nat = _pool_nat(policy, references, translation_type="nat64_ip_pool", nat64=True)
            if _explicitly_disabled(policy.status):
                nat = replace(nat, issues=(*nat.issues,
                    "Source firewall policy is explicitly disabled; activating its NAT is unsafe."),
                    policy_disabled=True)
            result.append(nat)

    return result


def _pool_nat(
    policy,
    references: ReferenceIndex,
    *,
    translation_type: str = "ip_pool",
    nat64: bool = False,
    pool_type_defaults: dict[tuple[str, str], str | int] | None = None,
) -> NormalizedSourceNAT:
    addresses: list[str] = []
    issues: list[str] = []
    pool_types: list[str | None] = []

    pool_names = policy.poolname or ()
    if not pool_names:
        issues.append(
            "NAT64 is enabled but no poolname is configured."
            if nat64
            else "IP-pool NAT is enabled but no poolname is configured."
        )

    for pool_name in pool_names:
        resolution = references.resolve_any(
            vdom=policy.vdom,
            name=pool_name,
            kinds=(
                ReferenceKind.IP_POOL,
            ),
        )

        if (
            resolution is None
            or not isinstance(
                resolution.target,
                FGIPPool,
            )
        ):
            issues.append(
                "IP pool "
                f"{pool_name!r} was not found."
            )
            continue

        pool = resolution.target
        pool_type = pool.type
        verified_type = (
            pool_type_defaults.get((owned_vdom(pool), pool.name))
            if pool_type_defaults is not None else None
        )
        if pool_type is None:
            pool_type = verified_type
        pool_types.append(pool_type)
        if not pool_type or ('type' not in (pool.explicit_fields or set()) and verified_type is None):
            issues.append(f"IP pool {pool_name!r} has no explicitly configured pool type.")
        elif pool_type.lower() != "overload":
            issues.append(f"IP pool {pool_name!r} uses unsupported pool type {pool.type!r}; only overload PAT is supported.")

        unsupported_settings = {
            "source_startip": pool.source_startip,
            "source_endip": pool.source_endip,
            "startport": pool.startport,
            "endport": pool.endport,
            "associated_interface": pool.associated_interface,
            "arp_reply": pool.arp_reply,
            "arp_intf": pool.arp_intf,
            "permit_any_host": pool.permit_any_host,
            "nat64": pool.nat64,
            "add_nat64_route": pool.add_nat64_route,
        }
        configured = [name for name, value in unsupported_settings.items() if value is not None]
        configured.extend(name for name, value in (("exclude_ip", pool.exclude_ip),) if value)
        configured.extend((pool.raw_extra or {}).keys())
        if configured:
            issues.append(f"IP pool {pool_name!r} has unsupported translation-affecting settings: {', '.join(sorted(set(configured)))}.")
        if nat64 and (pool.nat64 or "").lower() == "disable":
            issues.append(
                f"IP pool {pool_name!r} explicitly disables NAT64."
            )

        value = _pool_address(
            pool
        )

        if value is None:
            if pool.startip or pool.endip:
                issues.append(
                    "IP pool "
                    f"{pool_name!r} has only one explicitly configured "
                    "range endpoint; translated address cannot be derived safely."
                )
                continue
            issues.append(
                "IP pool "
                f"{pool_name!r} has no usable "
                "start/end address."
            )
            continue

        addresses.append(
            value
        )

    if nat64 and not addresses:
        issues.append(
            "No deterministic NAT64 source translation could be derived."
        )

    return NormalizedSourceNAT(
        vdom=policy.vdom,
        fixedport=policy.fixedport, port_preserve=policy.port_preserve,
        policy_id=policy.policy_id,
        policy_name=policy.name,
        translation_type=translation_type,
        pool_names=tuple(
            tuple(pool_names)
        ),
        translated_addresses=tuple(
            dict.fromkeys(addresses)
        ),
        egress_interfaces=tuple(policy.dstintf or ()),
        issues=tuple(issues),
        policy_disabled=_explicitly_disabled(policy.status),
        pool_types=tuple(pool_types),
    )


def _interface_nat(
    policy,
    references: ReferenceIndex,
    sdwan_zone_interfaces: dict[tuple[str, str], tuple[str, ...]],
) -> NormalizedSourceNAT:
    interface_names: list[str] = []
    addresses: list[str] = []
    issues: list[str] = []
    candidates: list[str] = []

    for name in policy.dstintf or ():
        resolution = references.resolve_any(
            vdom=policy.vdom,
            name=name,
            kinds=(
                ReferenceKind.INTERFACE,
                ReferenceKind.ZONE,
                ReferenceKind.SDWAN_ZONE,
            ),
        )

        if resolution is None:
            candidates.append(f"{name}: Unresolved")
            issues.append(
                "Outgoing interface/zone "
                f"{name!r} was not found."
            )
            continue

        if resolution.predefined:
            candidates.append(f"{name}: Egress IP (runtime-dependent)")
            issues.append(
                f"Outgoing interface {name!r} is non-specific; "
                "interface-address SNAT depends on the runtime "
                "egress path and cannot be derived deterministically."
            )
            continue

        if isinstance(
            resolution.target,
            FGInterface,
        ):
            interface_names.append(
                resolution.target.name
            )
            continue

        if isinstance(
            resolution.target,
            FGZone,
        ):
            interface_names.extend(
                resolution.target.members
            )
            if not resolution.target.members:
                candidates.append(f"{name}: No resolved members")
            continue

        if (
            resolution.kind
            == ReferenceKind.SDWAN_ZONE
        ):
            members = sdwan_zone_interfaces.get((policy.vdom, name), ())
            interface_names.extend(members)
            if not members:
                candidates.append(f"{name}: No resolved members")

    interface_names = list(
        dict.fromkeys(
            interface_names
        )
    )

    for interface_name in interface_names:
        interface = references.get(
            ReferenceKind.INTERFACE,
            vdom=policy.vdom,
            name=interface_name,
        )

        if not isinstance(
            interface,
            FGInterface,
        ):
            candidates.append(f"{interface_name}: Unresolved")
            issues.append(
                "Outgoing interface "
                f"{interface_name!r} was not found."
            )
            continue

        resolution = _interface_address(
            interface
        )

        if resolution.issue is not None:
            issues.append(resolution.issue)

        mode = (interface.mode or "").lower()
        if mode in {"dhcp", "pppoe"}:
            label = "ISP-assigned (PPPoE)" if mode == "pppoe" else "Dynamic (DHCP)"
        elif resolution.address:
            label = resolution.address
        elif interface.ip and interface.ip.strip().split()[0].split('/')[0] == "0.0.0.0":
            label = "Unassigned"
        elif not interface.ip or not interface.ip.strip():
            label = "No configured IPv4"
        else:
            label = "Unresolved IPv4"
        candidates.append(f"{interface_name}: {label}")

        if resolution.address is None:
            continue

        addresses.append(resolution.address)

    if len(interface_names) > 1:
        issues.append(
            "Multiple possible outgoing interfaces "
            "exist; interface-address NAT is "
            "runtime-path dependent."
        )

        addresses = []
    # A partially resolved egress set is not a deterministic address either.
    if issues:
        addresses = []

    return NormalizedSourceNAT(
        vdom=policy.vdom,
        fixedport=policy.fixedport, port_preserve=policy.port_preserve,
        policy_id=policy.policy_id,
        policy_name=policy.name,
        translation_type=(
            "interface_address"
        ),
        pool_names=(),
        translated_addresses=tuple(
            dict.fromkeys(addresses)
        ),
        egress_interfaces=tuple(
            interface_names
        ),
        issues=tuple(
            dict.fromkeys(issues)
        ),
        policy_disabled=_explicitly_disabled(policy.status),
        interface_address_candidates=tuple(dict.fromkeys(candidates)),
    )


def _explicitly_disabled(value: str | None) -> bool:
    return isinstance(value, str) and value.strip().lower() in {"disable", "disabled", "no", "0"}


def _interface_address(
    interface: FGInterface,
) -> _InterfaceAddressResult:
    if (
        interface.mode
        and interface.mode.lower()
        in {
            "dhcp",
            "pppoe",
        }
    ):
        return _InterfaceAddressResult(
            address=None,
            issue=(
                f"Outgoing interface {interface.name!r} uses "
                f"dynamic addressing mode {interface.mode.lower()!r}; "
                "interface-address SNAT is runtime-dependent."
            ),
        )

    if not interface.ip or not interface.ip.strip():
        return _InterfaceAddressResult(
            address=None,
            issue=(
                f"Outgoing interface {interface.name!r} has no "
                "explicitly configured IPv4 address; "
                "interface-address SNAT cannot be derived."
            ),
        )

    raw = interface.ip.strip()

    # FortiGate source forms commonly include:
    #
    # 192.0.2.1 255.255.255.0
    # 192.0.2.1/24
    first = raw.split()[0]

    try:
        address = ip_interface(first).ip if "/" in first else ip_address(first)
        if address.version != 4 or address.is_unspecified:
            return _InterfaceAddressResult(None, f"Outgoing interface {interface.name!r} has no usable static IPv4 address.")
        return _InterfaceAddressResult(str(address), None)

    except ValueError:
        return _InterfaceAddressResult(
            address=None,
            issue=(
                f"Outgoing interface {interface.name!r} has an explicit "
                "'ip' value that could not be parsed as a static IPv4 "
                "address; interface-address SNAT cannot be derived. "
                f"Source value: {_preview_source_value(raw)!r}."
            ),
        )


def _preview_source_value(
    value: str,
    *,
    max_length: int = 120,
) -> str:
    preview = " ".join(value.split())
    if len(preview) <= max_length:
        return preview
    return f"{preview[:max_length - 3]}..."


def _pool_address(
    pool: FGIPPool,
) -> str | None:
    if (
        pool.startip
        and pool.endip
    ):
        try:
            start, end = ip_address(pool.startip), ip_address(pool.endip)
        except ValueError:
            return None
        if start.version != 4 or end.version != 4 or start.is_unspecified or int(start) > int(end):
            return None
        return str(start) if start == end else f"{start}-{end}"

    return None


def _sdwan_zone_interface_index(
    config: FortiGateConfig,
    topology_context: TopologyBuildContext | None = None,
) -> dict[tuple[str, str], tuple[str, ...]]:
    grouped: dict[tuple[str, str], list[str]] = {}

    for sdwan in config.network.sdwan_settings:
        settings_index = (
            topology_context.sdwan_index(sdwan)
            if topology_context is not None
            else build_sdwan_settings_index(sdwan)
        )
        for member in sdwan.members:
            zone, resolution = resolve_sdwan_member_zone(sdwan, member, index=settings_index)
            name = member.zone or (zone if resolution == "Default" else None)
            if not name or not member.interface:
                continue

            grouped.setdefault(
                (sdwan.vdom, name),
                [],
            ).append(member.interface)

    return {
        key: tuple(interfaces)
        for key, interfaces in grouped.items()
    }

def _enabled(
    value: str | None,
) -> bool:
    return (
        value or ""
    ).lower() == "enable"
