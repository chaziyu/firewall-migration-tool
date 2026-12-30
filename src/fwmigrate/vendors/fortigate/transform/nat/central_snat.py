from __future__ import annotations

from ...relationships.references.scope import owned_vdom
from .models import NATDiagnostic, NATDiagnosticCode, NormalizedCentralSNAT, with_diagnostics
from .mode import nat_modes
from ..context import TransformationContext

def transform_central_nat(config, *, effective_values=(), context: TransformationContext | None = None):
    if context is not None:
        effective_values = effective_values or context.effective_values
    result = []
    modes = context.nat_modes if context is not None else nat_modes(config, effective_values)
    for order, rule in enumerate(config.nat.central_snat_rules):
        diagnostics = []
        if rule.raw_extra:
            diagnostics.append(NATDiagnostic(
                code=NATDiagnosticCode.CENTRAL_UNSUPPORTED_SETTINGS,
                message="Central SNAT has unsupported source settings.",
                field="raw_extra",
            ))
        if rule.status not in {"enable", "disable"} or rule.type not in {"ipv4", "ipv6"}:
            diagnostics.append(NATDiagnostic(
                code=NATDiagnosticCode.CENTRAL_MISSING_STATE_OR_FAMILY,
                message="Central SNAT requires explicit state and address family.",
                field="status",
            ))
        if rule.policy_id is None or rule.policy_id <= 0:
            diagnostics.append(NATDiagnostic(
                code=NATDiagnosticCode.CENTRAL_MISSING_IDENTITY,
                message="Central SNAT identity is missing or dynamically allocated.",
                field="policy_id",
            ))
        translation = "no_nat" if rule.nat == "disable" else None
        if rule.nat == "enable" and rule.type == "ipv4":
            translation = "ip_pool" if rule.nat_ippool else "interface_address"
        if translation is None:
            diagnostics.append(NATDiagnostic(
                code=NATDiagnosticCode.CENTRAL_TRANSLATION_MODE_UNKNOWN,
                message="Central SNAT translation mode is not explicit or supported.",
                field="nat",
            ))
        mode = modes.get(owned_vdom(rule))
        applicability = ("Inactive: policy NAT mode" if mode == "Policy NAT" else
                         "Disabled" if rule.status == "disable" else
                         "Applicable" if mode == "Central NAT" else "Mode unverified")
        entry = NormalizedCentralSNAT(
            rule.vdom, rule.policy_id, order, translation,
            tuple(rule.nat_ippool or ()), rule.orig_port, rule.nat_port,
            rule.port_preserve, tuple(d.message for d in diagnostics), applicability,
        )
        result.append(with_diagnostics(entry, tuple(diagnostics)))
    return tuple(result)
