"""Shared scoped unit helpers for Check Point -> FortiGate / PAN-OS.

Each pair runs real scoped handlers:
  - addresses: Check Point hosts, networks, ranges and groups only
  - services: Check Point services and groups only
  - policies (atomic traffic unit): topology, ordered-layer flattening,
    access policies, and NAT — reusing cached addresses & services.

The finalizer validates and renders the assembled plan built directly from
unit results and never falls back to a complete legacy planner.
"""

from __future__ import annotations

from dataclasses import replace
import re
from typing import Any, Mapping

from .checkpoint_source_scope import _domain_aliases, available_domains, propose_source_options, resolve_source_scope
from .contracts import (
    AssembledOutput,
    ConversionDiagnostic,
    ConversionItem,
    ConversionItemStatus,
    ConversionMappingField,
    ConversionStatus,
    ResolvedRun,
    RunContext,
    UnitResult,
)

_READY = frozenset({"CREATE", "CONFIGURE"})


def resolve_cp_scope(
    ctx: RunContext,
    *,
    options_type: Any,
    finding_type: Any,
    req_builder: Any,
):
    try:
        raw_opts = options_type(**ctx.options)
    except TypeError as exc:
        raise ValueError("Invalid Check Point conversion options") from exc
    aliases = _domain_aliases(ctx.config)
    domains = available_domains(ctx.config, aliases=aliases)
    parsed = propose_source_options(
        ctx.config, raw_opts, planning_scope=ctx.scope, domains=domains, aliases=aliases,
    )
    scoped, scope_finding = resolve_source_scope(
        ctx.config, parsed, ctx.derived, finding_type=finding_type,
        planning_scope=ctx.scope, domains=domains, aliases=aliases,
    )
    requested = raw_opts.to_dict()
    if scoped is not None and ctx.scope == "full":
        # Only corresponding physical port numbers are provisional candidates.
        # VLANs, aliases and ambiguous collisions remain unresolved.
        pan_target = hasattr(parsed, "target_vsys")
        mappings = dict(parsed.interface_mapping)
        used = set(mappings.values())
        candidates = {}
        for iface in scoped.gaia_interfaces:
            name = getattr(iface, "name", None) or ""
            match = re.fullmatch(r"eth([1-9][0-9]*)", name)
            if (not match or getattr(iface, "vlan_id", None) is not None
                    or getattr(iface, "parent_interface", None)
                    or (getattr(iface, "state", None) or "on").lower() in {"off", "down", "disabled"}):
                continue
            target = f"ethernet1/{match[1]}" if pan_target else f"port{match[1]}"
            if name not in mappings and len(target) <= 15:
                candidates.setdefault(target, []).append(name)
        for target, names in candidates.items():
            if target not in used and len(names) == 1:
                mappings[names[0]] = target
        parsed = replace(parsed, interface_mapping=mappings)
    decisions = req_builder(ctx.config, parsed, planning_scope=ctx.scope, domains=domains, aliases=aliases)
    # Domain-filtered objects can be reused across scopes, but a failed full
    # scope resolution must never reuse successful object-only units (or vice versa).
    object_inputs = {"domain": parsed.source_domain, "blocked": scoped is None}
    return ResolvedRun(
        (parsed, tuple(decisions), scoped, scope_finding, requested),
        {"addresses": object_inputs, "services": object_inputs, "policies": parsed.to_dict()},
    )


def clone_cp_naming(naming_cls: Any, *sources: Any) -> Any:
    merged = naming_cls()
    for src in sources:
        if src is None:
            continue
        for ns, bucket in src._used.items():
            merged._used.setdefault(ns, {}).update(bucket)
    return merged


def clone_cp_object_bundle(bundle: Any) -> Any:
    if bundle is None:
        return None
    updates: dict[str, Any] = {}
    for field_name, value in vars(bundle).items():
        if isinstance(value, list):
            updates[field_name] = list(value)
        elif isinstance(value, dict):
            updates[field_name] = dict(value)
        elif isinstance(value, set):
            updates[field_name] = set(value)
    return replace(bundle, **updates)


def finalize_checkpoint_units(
    unit_results: Mapping[str, UnitResult],
    *,
    plan: Any,
    options: Any,
    scope: str,
    validate_plan_fn: Any,
    renderer_cls: Any,
    requested_options: Mapping[str, Any],
) -> AssembledOutput:
    validated = validate_plan_fn(plan)
    renderer = renderer_cls()
    rows = renderer.describe(validated) if hasattr(renderer, "describe") else []
    items: list[ConversionItem] = []
    ready_keys: set[str] = set()
    for row in rows:
        disp = row.get("render_disposition", "")
        blockers = row.get("blocking_reasons") or row.get("blockers") or ()
        key = row.get("key") or row.get("source_name") or ""
        if disp in _READY and not blockers:
            st = ConversionItemStatus.CONVERTED
            ready_keys.add(key)
        elif any("missing" in str(b).lower() or "mapping" in str(b).lower() for b in blockers):
            st = ConversionItemStatus.NEEDS_INPUT
        elif disp == "EXCLUDE":
            st = ConversionItemStatus.EXCLUDED
        else:
            st = ConversionItemStatus.BLOCKED
        items.append(ConversionItem(
            key=key,
            family=str(row.get("family", row.get("source_kind", "general"))),
            source_scope=str(row.get("source_scope", "")),
            source_kind=str(row.get("source_kind", "")),
            source_name=str(row.get("source_name", key)),
            target_kind=str(row.get("target_kind", "")),
            target_name=str(row.get("target_name", "")),
            status=st,
            reason="; ".join(str(b) for b in blockers) or None,
            dependencies=tuple(row.get("dependencies") or ()),
        ))

    findings = tuple(getattr(validated, "findings", ()) or ())
    has_blocking_finding = any(bool(getattr(f, "blocking", False)) for f in findings)

    if has_blocking_finding and scope == "full":
        commands = ()
        report = {"plan_status": "BLOCKED"}
    elif hasattr(renderer, "render"):
        rendered = renderer.render(validated)
        commands = tuple(getattr(rendered, "commands", ()) or ())
        report = dict(getattr(rendered, "report", {}) or {})
    else:
        commands = ()
        report = {}

    diagnostics = [
        ConversionDiagnostic(
            str(getattr(f, "code", "FINDING")),
            str(getattr(f, "severity", "warning")),
            str(getattr(f, "message", str(f))),
            "general",
        )
        for f in findings
    ]
    mapping_fields = []
    for decision in getattr(plan, "decisions", ()):
        key = decision.key
        family, sep, name = key.partition(":")
        path = ({"interfaces": "interface_mapping", "zones": "zone_mapping"}[family], name) if sep and family in {"interfaces", "zones"} else ()
        # Do not require an absent optional package/layer when there are no choices.
        if key in {"policy_package", "access_layer", "source_gateway", "gaia_gateway"} and not decision.choices and not decision.value:
            continue
        mapping_fields.append(ConversionMappingField.project(
            key=key, label=decision.label, family=family if path else "general",
            value=decision.value, choices=tuple(decision.choices),
            resolved=decision.value not in (None, ""),
            provenance=("override" if (path and decision.source_name in (requested_options.get(path[0]) or {}))
                        else "assumption" if family == "interfaces" and decision.value
                        else "source" if key in {"source_domain", "policy_package", "access_layer"} or family == "zones"
                        else "assumption"),
            source_scope=decision.source_scope, source_name=decision.source_name,
            mapping_path=path,
        ))
    has_blocked = any(i.status is ConversionItemStatus.BLOCKED for i in items)
    if (has_blocking_finding and scope == "full") or (not commands and not ready_keys):
        status = ConversionStatus.BLOCKED
    elif has_blocked:
        status = ConversionStatus.PARTIAL
    else:
        status = ConversionStatus.READY

    return AssembledOutput(
        status=status,
        commands=commands,
        items=tuple(items),
        mappings=tuple(mapping_fields),
        diagnostics=tuple(diagnostics),
        report={
            **report,
            "unit_summaries": {fam: res.report_fragment for fam, res in unit_results.items()},
        },
        is_partial=status is not ConversionStatus.READY,
    )


__all__ = [
    "clone_cp_naming",
    "clone_cp_object_bundle",
    "finalize_checkpoint_units",
    "resolve_cp_scope",
]
