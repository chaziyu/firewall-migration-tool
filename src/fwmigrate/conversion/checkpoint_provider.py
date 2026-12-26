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
    merged = {**dict(ctx.target_settings), **dict(ctx.mappings)}
    try:
        raw_opts = options_type(**merged)
    except TypeError as exc:
        raise ValueError("Invalid Check Point conversion options") from exc
    aliases = _domain_aliases(ctx.config)
    domains = available_domains(ctx.config, aliases=aliases)
    parsed = propose_source_options(
        ctx.config, raw_opts, planning_scope=ctx.scope, domains=domains, aliases=aliases,
    )
    decisions = req_builder(ctx.config, parsed, planning_scope=ctx.scope, domains=domains, aliases=aliases)
    scoped, scope_finding = resolve_source_scope(
        ctx.config, parsed, ctx.derived, finding_type=finding_type,
        planning_scope=ctx.scope, domains=domains, aliases=aliases,
    )
    # Domain-filtered objects can be reused across scopes, but a failed full
    # scope resolution must never reuse successful object-only units (or vice versa).
    object_inputs = {"domain": parsed.source_domain, "blocked": scoped is None}
    return ResolvedRun(
        (parsed, tuple(decisions), scoped, scope_finding),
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
    selected_keys: frozenset[str] | None,
    validate_plan_fn: Any,
    renderer_cls: Any,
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
            selectable=st is ConversionItemStatus.CONVERTED,
        ))

    findings = tuple(getattr(validated, "findings", ()) or ())
    has_blocking_finding = any(bool(getattr(f, "blocking", False)) for f in findings)

    selected = ready_keys if selected_keys is None else (ready_keys & set(selected_keys))
    if has_blocking_finding and scope == "full":
        commands = ()
        report = {"plan_status": "BLOCKED"}
    elif hasattr(renderer, "render"):
        rendered = renderer.render(validated, approved_items=selected)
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
        mapping_fields.append(ConversionMappingField(
            key=key, label=decision.label, family=family if path else "general",
            value=decision.value, choices=tuple(decision.choices),
            status="confirmed" if decision.value not in (None, "") else "pending",
            source_scope=decision.source_scope, source_name=decision.source_name,
            mapping_path=path,
        ))
    has_blocked = any(i.status is ConversionItemStatus.BLOCKED for i in items)
    if (has_blocking_finding and scope == "full") or (not commands and not ready_keys):
        status = ConversionStatus.BLOCKED
    elif has_blocked or scope != "full" or len(selected) < len(ready_keys):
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
