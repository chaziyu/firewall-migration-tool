from __future__ import annotations

from dataclasses import replace
from ...model.network.interface import FGInterface
from ...model.nat.ip_pool import FGIPPool
from ...model.config import FortiGateConfig
from ...relationships.references.scope import owned_vdom
from ...model.network.zone import FGZone
from ...relationships.topology.context import TopologyBuildContext
from ...relationships.references import ReferenceIndex, ReferenceKind, build_reference_index
from .models import NATDiagnostic, NATDiagnosticCode, NormalizedSourceNAT, with_diagnostics


def _append_diagnostic(nat: NormalizedSourceNAT, diagnostic: NATDiagnostic, **updates) -> NormalizedSourceNAT:
    diagnostics = (*nat.diagnostics, diagnostic)
    updated = replace(nat, issues=(*nat.issues, diagnostic.message), **updates)
    return with_diagnostics(updated, diagnostics)
from .mode import nat_modes
from .translation import _enabled, _explicitly_disabled, _interface_address, _pool_address, _sdwan_zone_interface_index
from ..context import TransformationContext

def transform_nat(
    config: FortiGateConfig,
    *,
    references: ReferenceIndex | None = None,
    effective_values=(),
    topology_context: TopologyBuildContext | None = None,
    context: TransformationContext | None = None,
) -> list[NormalizedSourceNAT]:
    if context is not None:
        references = references or context.references
        effective_values = effective_values or context.effective_values
        topology_context = topology_context or context.topology
    references = (
        references
        or build_reference_index(config)
    )
    sdwan_zone_interfaces = _sdwan_zone_interface_index(config, topology_context)
    modes = context.nat_modes if context is not None else nat_modes(config, effective_values)
    central_scopes = {owned_vdom(row) for row in config.nat.central_snat_rules if owned_vdom(row) is not None}
    pool_type_candidates = {}
    for entry in effective_values:
        if entry.kind == "ip_pool" and entry.field == "type":
            pool_type_candidates.setdefault((entry.vdom, entry.name), []).append(entry.value)
    pool_type_defaults = {key: values[0] for key, values in pool_type_candidates.items() if len(values) == 1}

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
            diag = NATDiagnostic(
                code=NATDiagnosticCode.UNSUPPORTED_TRANSLATION_MODE,
                message=f"FortiGate {', '.join(special_modes)} translation requires manual review; no PAN-OS NAT was inferred.",
                field="nat",
            )
            entry = NormalizedSourceNAT(
                vdom=policy.vdom,
                fixedport=policy.fixedport, port_preserve=policy.port_preserve,
                policy_id=policy.policy_id,
                policy_name=policy.name,
                translation_type="unsupported_" + "_".join(name.lower().replace(" ", "_") for name in special_modes),
                pool_names=tuple(policy.poolname6 or ()) if nat46 else tuple(policy.poolname or ()),
                translated_addresses=(),
                egress_interfaces=tuple(policy.dstintf or ()),
                issues=(diag.message,),
                policy_disabled=_explicitly_disabled(policy.status),
                applicability="Disabled" if _explicitly_disabled(policy.status) else "Review required",
            )
            result.append(with_diagnostics(entry, (diag,)))
            continue

        if ordinary_nat:
            if _explicitly_disabled(policy.ippool):
                nat = _interface_nat(policy, references, sdwan_zone_interfaces)
                if policy.poolname:
                    nat = _append_diagnostic(nat, NATDiagnostic(
                        code=NATDiagnosticCode.POOL_INACTIVE,
                        message="IP pool references are inactive because ippool is disabled; review retained pool settings.",
                        field="ippool",
                    ))
            elif _enabled(policy.ippool) or policy.poolname:
                nat = _pool_nat(policy, references, pool_type_defaults=pool_type_defaults)
                if policy.poolname and not _enabled(policy.ippool):
                    nat = _append_diagnostic(nat, NATDiagnostic(
                        code=NATDiagnosticCode.POOL_ACTIVATION_UNKNOWN,
                        message="IP pool activation is not explicitly verified.",
                        field="ippool",
                    ))
            else:
                nat = _interface_nat(policy, references, sdwan_zone_interfaces)
            scope = owned_vdom(policy)
            mode = modes.get(scope)
            if mode == "Central NAT":
                nat = _append_diagnostic(nat, NATDiagnostic(
                    code=NATDiagnosticCode.CENTRAL_NAT_INACTIVE,
                    message="Policy-based IPv4 SNAT is ignored in central NAT mode.",
                    field="nat",
                ), applicability="Inactive: central NAT mode")
            elif mode == "Policy NAT":
                nat = with_diagnostics(replace(nat, applicability="Applicable"), nat.diagnostics)
            elif scope in central_scopes:
                nat = _append_diagnostic(nat, NATDiagnostic(
                    code=NATDiagnosticCode.NAT_MODE_UNKNOWN,
                    message="Central SNAT is configured but effective NAT mode is unverified.",
                    field="nat",
                ))
            if policy.action == "deny":
                nat = _append_diagnostic(nat, NATDiagnostic(
                    code=NATDiagnosticCode.DENY_POLICY_INACTIVE,
                    message="Deny policy does not perform source NAT.",
                    field="action",
                ), applicability="Inactive: deny policy")
            if _explicitly_disabled(policy.status):
                nat = _append_diagnostic(nat, NATDiagnostic(
                    code=NATDiagnosticCode.POLICY_DISABLED,
                    message="Source firewall policy is explicitly disabled; activating its NAT is unsafe.",
                    field="status",
                ), policy_disabled=True, applicability="Disabled")
            result.append(nat)

        if nat64:
            nat = _pool_nat(policy, references, translation_type="nat64_ip_pool", nat64=True)
            if _explicitly_disabled(policy.status):
                nat = _append_diagnostic(nat, NATDiagnostic(
                    code=NATDiagnosticCode.POLICY_DISABLED,
                    message="Source firewall policy is explicitly disabled; activating its NAT is unsafe.",
                    field="status",
                ), policy_disabled=True)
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
    diagnostics: list[NATDiagnostic] = []
    pool_types: list[str | None] = []

    pool_names = policy.poolname or ()
    if not pool_names:
        diagnostics.append(NATDiagnostic(
            code=NATDiagnosticCode.POOL_NAME_MISSING,
            message=(
                "NAT64 is enabled but no poolname is configured."
                if nat64
                else "IP-pool NAT is enabled but no poolname is configured."
            ),
            field="poolname",
        ))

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
            diagnostics.append(NATDiagnostic(
                code=NATDiagnosticCode.POOL_MISSING,
                message=(
                    "IP pool "
                    f"{pool_name!r} was not found."
                ),
                field="poolname",
                target=pool_name,
            ))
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
            diagnostics.append(NATDiagnostic(
                code=NATDiagnosticCode.POOL_TYPE_UNKNOWN,
                message=f"IP pool {pool_name!r} has no explicitly configured pool type.",
                field="type",
                target=pool_name,
            ))
        elif pool_type.lower() != "overload":
            diagnostics.append(NATDiagnostic(
                code=NATDiagnosticCode.POOL_TYPE_UNSUPPORTED,
                message=f"IP pool {pool_name!r} uses unsupported pool type {pool.type!r}; only overload PAT is supported.",
                field="type",
                target=pool_name,
            ))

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
            diagnostics.append(NATDiagnostic(
                code=NATDiagnosticCode.UNSUPPORTED_TRANSLATION_SETTINGS,
                message=f"IP pool {pool_name!r} has unsupported translation-affecting settings: {', '.join(sorted(set(configured)))}.",
                field="poolname",
                target=pool_name,
            ))
        if nat64 and (pool.nat64 or "").lower() == "disable":
            diagnostics.append(NATDiagnostic(
                code=NATDiagnosticCode.POOL_NAT64_DISABLED,
                message=f"IP pool {pool_name!r} explicitly disables NAT64.",
                field="nat64",
                target=pool_name,
            ))

        value = _pool_address(
            pool
        )

        if value is None:
            if pool.startip or pool.endip:
                diagnostics.append(NATDiagnostic(
                    code=NATDiagnosticCode.POOL_RANGE_INCOMPLETE,
                    message=(
                        "IP pool "
                        f"{pool_name!r} has only one explicitly configured "
                        "range endpoint; translated address cannot be derived safely."
                    ),
                    field="startip",
                    target=pool_name,
                ))
                continue
            diagnostics.append(NATDiagnostic(
                code=NATDiagnosticCode.POOL_RANGE_INVALID,
                message=(
                    "IP pool "
                    f"{pool_name!r} has no usable "
                    "start/end address."
                ),
                field="startip",
                target=pool_name,
            ))
            continue

        addresses.append(
            value
        )

    if nat64 and not addresses:
        diagnostics.append(NATDiagnostic(
            code=NATDiagnosticCode.NAT64_UNRESOLVED,
            message="No deterministic NAT64 source translation could be derived.",
            field="poolname",
        ))

    entry = NormalizedSourceNAT(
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
        issues=tuple(d.message for d in diagnostics),
        policy_disabled=_explicitly_disabled(policy.status),
        pool_types=tuple(pool_types),
    )
    return with_diagnostics(entry, tuple(diagnostics))

def _interface_nat(
    policy,
    references: ReferenceIndex,
    sdwan_zone_interfaces: dict[tuple[str, str], tuple[str, ...]],
) -> NormalizedSourceNAT:
    interface_names: list[str] = []
    addresses: list[str] = []
    diagnostics: list[NATDiagnostic] = []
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
            diagnostics.append(NATDiagnostic(
                code=NATDiagnosticCode.EGRESS_MISSING,
                message=(
                    "Outgoing interface/zone "
                    f"{name!r} was not found."
                ),
                field="dstintf",
                target=name,
            ))
            continue

        if resolution.predefined:
            candidates.append(f"{name}: Egress IP (runtime-dependent)")
            diagnostics.append(NATDiagnostic(
                code=NATDiagnosticCode.RUNTIME_NONSPECIFIC_EGRESS,
                message=(
                    f"Outgoing interface {name!r} is non-specific; "
                    "interface-address SNAT depends on the runtime "
                    "egress path and cannot be derived deterministically."
                ),
                field="dstintf",
                target=name,
            ))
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
            diagnostics.append(NATDiagnostic(
                code=NATDiagnosticCode.EGRESS_MISSING,
                message=(
                    "Outgoing interface "
                    f"{interface_name!r} was not found."
                ),
                field="dstintf",
                target=interface_name,
            ))
            continue

        resolution = _interface_address(
            interface
        )

        if resolution.diagnostic is not None:
            diagnostics.append(resolution.diagnostic)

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
        diagnostics.append(NATDiagnostic(
            code=NATDiagnosticCode.RUNTIME_MULTIPLE_EGRESS,
            message=(
                "Multiple possible outgoing interfaces "
                "exist; interface-address NAT is "
                "runtime-path dependent."
            ),
            field="dstintf",
        ))

        addresses = []
    # A partially resolved egress set is not a deterministic address either.
    if diagnostics:
        addresses = []

    seen_diagnostics: set[tuple[NATDiagnosticCode, str]] = set()
    unique_diagnostics: list[NATDiagnostic] = []
    for diag in diagnostics:
        key = (diag.code, diag.message)
        if key not in seen_diagnostics:
            seen_diagnostics.add(key)
            unique_diagnostics.append(diag)

    entry = NormalizedSourceNAT(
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
        issues=tuple(d.message for d in unique_diagnostics),
        policy_disabled=_explicitly_disabled(policy.status),
        interface_address_candidates=tuple(dict.fromkeys(candidates)),
    )
    return with_diagnostics(entry, tuple(unique_diagnostics))
