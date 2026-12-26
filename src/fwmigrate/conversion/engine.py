"""Unified offline conversion engine with real unit-level L2/L3/L4 caching.

Workflow:
    Native Source Analysis (L1 AnalysisCache)
    -> Filter Supported Scope (L2 Scope Cache)
    -> Resolve Cached Conversion Units (L3 Unit Cache)
    -> Execute Missing or Dirty Handlers Only
    -> Cross-Family Validation & Native Rendering
    -> Assemble and Retain Result (L4 Session/Output Cache)
    -> Export (zero semantic conversion)
"""

from __future__ import annotations

from dataclasses import replace
import io
import json
from threading import RLock
import time
import uuid
import zipfile
from typing import Any, BinaryIO, Callable, Mapping

from fwmigrate.application.contracts import AnalysisResult, ArtifactResult
from fwmigrate.application.errors import ConflictError, NotFoundError, ValidationError
from fwmigrate.collection import CollectionStatus
from fwmigrate.collection.snapshot import FORMAT

from .artifact import command_sha256
from .cache import ConversionCache
from .contracts import (
    AssembledOutput,
    ConversionCapability,
    ConversionItemStatus,
    ConversionOutput,
    ConversionSession,
    ConversionStatus,
    RunContext,
    UnitContext,
    UnitResult,
)
from .dependencies import (
    build_scope_bundle,
    fingerprint,
    relevant_mappings_for_capability,
    source_candidates_fingerprint,
    validate_scope,
)
from .registry import ConversionPairRegistry, PairRegistration, conversion_pairs

_COMPLETE_PART_STATUSES = frozenset({"SUCCESS", "SUCCESS_WITH_DATA", "SUCCESS_EMPTY", "EMPTY"})


def require_complete_collection(entry: AnalysisResult) -> None:
    """Ensure live-collected sources are complete before offline conversion."""
    collection_status = getattr(entry, "collection_status", None)
    evidence = getattr(entry, "evidence", None)
    is_snapshot = isinstance(evidence, dict) and (
        evidence.get("format") == FORMAT
        or "collection_method" in evidence
        or "parts" in evidence
        or "status" in evidence
    )
    if collection_status is not None:
        normalized_status = getattr(collection_status, "value", collection_status)
        if normalized_status != CollectionStatus.SUCCESS.value:
            raise ValidationError("Conversion requires a complete live collection; this source is PARTIAL or FAILED.")
        if not isinstance(evidence, dict):
            raise ValidationError("Conversion requires complete collection evidence metadata.")
    if is_snapshot:
        if collection_status is None:
            raise ValidationError("Conversion requires a complete live collection; collection status is missing.")
        if evidence.get("status") != CollectionStatus.SUCCESS.value:
            raise ValidationError("Conversion requires a complete live collection; this source is PARTIAL or FAILED.")
        parts = evidence.get("parts")
        if not isinstance(parts, (list, tuple)):
            raise ValidationError("Conversion requires a complete live collection; collection parts metadata is missing.")
        if any(
            not isinstance(part, dict)
            or not part.get("complete")
            or part.get("status") not in _COMPLETE_PART_STATUSES
            for part in parts
        ):
            raise ValidationError("Conversion requires a complete live collection; one or more collection parts are incomplete.")


def _clone_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {k: _clone_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clone_value(v) for v in value]
    return value


def _apply_mapping_patch(old: Mapping[str, Any], patch: Mapping[str, Any]) -> tuple[dict[str, Any], bool]:
    """Recursively merge individual mapping updates and removals (`None` deletes a key)."""
    merged = _clone_value(old)
    changed = False
    for key, value in patch.items():
        if value is None:
            if key in merged:
                del merged[key]
                changed = True
        elif isinstance(value, Mapping) and isinstance(merged.get(key), Mapping):
            nested, nested_changed = _apply_mapping_patch(merged[key], value)
            if nested_changed:
                merged[key] = nested
                changed = True
        elif isinstance(value, Mapping):
            cleaned, _ = _apply_mapping_patch({}, value)
            if key not in merged or merged[key] != cleaned:
                merged[key] = cleaned
                changed = True
        else:
            cloned = _clone_value(value)
            if key not in merged or merged[key] != cloned:
                merged[key] = cloned
                changed = True
    return merged, changed


def _unit_output_fingerprint(result: UnitResult) -> str:
    return fingerprint({
        "family": result.family,
        "items": [i.to_dict() for i in result.items],
        "commands": list(result.commands),
        "mappings": [m.to_dict() for m in result.mappings],
        "diagnostics": [d.to_dict() for d in result.diagnostics],
        "payload": result.payload,
        "report_fragment": result.report_fragment,
        "is_partial": result.is_partial,
    })


def _build_summary(
    assembled: AssembledOutput,
    outside_scope_counts: dict[str, int],
    *,
    recomputed_families: tuple[str, ...],
    reused_families: tuple[str, ...],
) -> dict[str, Any]:
    counts = {
        ConversionItemStatus.CONVERTED.value: 0,
        ConversionItemStatus.NEEDS_INPUT.value: 0,
        ConversionItemStatus.BLOCKED.value: 0,
        ConversionItemStatus.EXCLUDED.value: 0,
    }
    for item in assembled.items:
        counts[item.status.value] = counts.get(item.status.value, 0) + 1
    return {
        "total_items": len(assembled.items),
        "counts": counts,
        "command_count": len(assembled.commands),
        "pending_mappings": sum(
            1 for m in assembled.mappings if m.required and m.status == "pending"
        ),
        "diagnostic_count": len(assembled.diagnostics),
        "outside_scope_counts": dict(outside_scope_counts),
        "recomputed_families": list(recomputed_families),
        "reused_families": list(reused_families),
    }


def _assemble_result(
    *,
    conversion_id: str,
    revision: int,
    reg: PairRegistration,
    source_id: str,
    source_digest: str,
    scope: str,
    assembled: AssembledOutput,
    output: ConversionOutput,
    outside_scope_counts: dict[str, int],
    recomputed_families: tuple[str, ...],
    reused_families: tuple[str, ...],
    selected_keys: tuple[str, ...] | None,
) -> dict[str, Any]:
    return {
        "conversion_id": conversion_id,
        "revision": revision,
        "pair": reg.pair_id,
        "source_vendor": reg.source_vendor,
        "target_vendor": reg.target_vendor,
        "target_version": reg.target_version,
        "source_id": source_id,
        "source_digest": source_digest,
        "scope": scope,
        "status": assembled.status.value,
        "selected_keys": list(selected_keys) if selected_keys is not None else None,
        "summary": _build_summary(
            assembled,
            outside_scope_counts,
            recomputed_families=recomputed_families,
            reused_families=reused_families,
        ),
        "mappings": [m.to_dict() for m in assembled.mappings],
        "items": [i.to_dict() for i in assembled.items],
        "diagnostics": [d.to_dict() for d in assembled.diagnostics],
        "output": output.to_summary(),
    }


class ConversionEngine:
    """Single shared conversion engine with real unit-level L2/L3/L4 caching."""

    def __init__(
        self,
        *,
        registry: ConversionPairRegistry | None = None,
        cache: ConversionCache | None = None,
        source_reporters: Any = None,
        uuid_factory: Callable[[], uuid.UUID] = uuid.uuid4,
    ) -> None:
        self.registry = registry if registry is not None else conversion_pairs
        self.cache = cache if cache is not None else ConversionCache()
        self.source_reporters = source_reporters
        self._uuid_factory = uuid_factory
        self._update_lock = RLock()

    def list_pairs(self, *, source_vendor: str | None = None) -> list[dict[str, Any]]:
        pairs = self.registry.list()
        if source_vendor:
            sv = source_vendor.strip().casefold()
            pairs = tuple(p for p in pairs if p.source_vendor == sv)
        return [p.public_metadata(include_capabilities=True) for p in pairs]

    def _resolve_pair(self, pair_id: str) -> PairRegistration:
        try:
            return self.registry.get_pair(pair_id)
        except KeyError as exc:
            raise NotFoundError(f"Conversion pair '{pair_id}' is not supported") from exc

    def _resolve_scope_bundle(
        self,
        reg: PairRegistration,
        analysis: Any,
        source_digest: str,
        scope: str,
        session_id: str | None,
    ) -> tuple[tuple[ConversionCapability, ...], dict[str, int], dict[str, Any]]:
        scope_key = fingerprint({
            "session": session_id or "",
            "source_digest": source_digest,
            "pair": reg.pair_id,
            "target_version": reg.target_version,
            "scope": scope,
            "converter_version": reg.converter_version,
        })
        cached = self.cache.get_scope(scope_key)
        if cached is not None:
            return cached
        provider = reg.load_provider()
        all_caps = provider.capabilities()
        config = getattr(getattr(analysis, "extracted", None), "config", None) or getattr(analysis, "config", analysis)
        bundle = build_scope_bundle(config, all_caps, scope)
        self.cache.put_scope(scope_key, bundle, session_id=session_id)
        return bundle

    def convert(
        self,
        entry: AnalysisResult,
        *,
        pair_id: str,
        scope: str = "full",
        target_settings: Mapping[str, Any] | None = None,
        mappings: Mapping[str, Any] | None = None,
        selected_keys: list[str] | tuple[str, ...] | None = None,
        session_id: str | None = None,
    ) -> ConversionSession:
        """Start or reuse unit-cached conversion for one source, pair, and scope."""
        require_complete_collection(entry)
        reg = self._resolve_pair(pair_id)
        if entry.source_vendor.casefold() != reg.source_vendor:
            raise ValidationError(
                f"Source vendor '{entry.source_vendor}' does not match pair '{reg.pair_id}'"
            )
        validated_scope = validate_scope(scope)
        settings = dict(target_settings or {})
        cleaned_mappings, _ = _apply_mapping_patch({}, mappings or {})
        sel_tuple = tuple(selected_keys) if selected_keys is not None else None
        source_id = entry.evidence_id or entry.source_digest

        return self._execute_run(
            conversion_id=self._uuid_factory().hex,
            revision=1,
            reg=reg,
            entry=entry,
            source_id=source_id,
            scope=validated_scope,
            target_settings=settings,
            mappings=cleaned_mappings,
            selected_keys=sel_tuple,
            session_id=session_id,
        )

    def update(
        self,
        conversion_id: str,
        *,
        expected_revision: int,
        entry: AnalysisResult | None = None,
        scope: str | None = None,
        target_settings: Mapping[str, Any] | None = None,
        mappings: Mapping[str, Any] | None = None,
        selected_keys: list[str] | tuple[str, ...] | None = None,
        session_id: str | None = None,
    ) -> ConversionSession:
        """Apply incremental updates atomically; reject stale revisions."""
        with self._update_lock:
            existing = self.cache.get_session(conversion_id, session_id=session_id)
            if existing is None:
                raise NotFoundError("Conversion session not found or expired")
            if existing.revision != expected_revision:
                raise ConflictError(
                    f"Stale conversion revision {expected_revision}; current revision is {existing.revision}"
                )

            reg = self._resolve_pair(existing.pair)
            new_scope = validate_scope(scope) if scope is not None else existing.scope
            scope_changed = new_scope != existing.scope

            new_settings, settings_changed = _apply_mapping_patch(
                existing.target_settings, target_settings or {}
            )
            new_mappings, mappings_changed = _apply_mapping_patch(
                existing.mappings, mappings or {}
            )
            new_selected = tuple(selected_keys) if selected_keys is not None else existing.selected_keys
            selection_changed = new_selected != existing.selected_keys

            if not scope_changed and not settings_changed and not mappings_changed and not selection_changed:
                return existing
            if entry is None:
                raise ValidationError("Source analysis is required to apply conversion updates")

            return self._execute_run(
                conversion_id=existing.conversion_id,
                revision=existing.revision + 1,
                reg=reg,
                entry=entry,
                source_id=existing.source_id,
                scope=new_scope,
                target_settings=new_settings,
                mappings=new_mappings,
                selected_keys=new_selected,
                session_id=session_id,
                created_at=existing.created_at,
            )

    def _execute_run(
        self,
        *,
        conversion_id: str,
        revision: int,
        reg: PairRegistration,
        entry: AnalysisResult,
        source_id: str,
        scope: str,
        target_settings: dict[str, Any],
        mappings: dict[str, Any],
        selected_keys: tuple[str, ...] | None,
        session_id: str | None,
        created_at: float | None = None,
    ) -> ConversionSession:
        active_caps, outside_counts, candidates_by_family = self._resolve_scope_bundle(
            reg, entry.analysis, entry.source_digest, scope, session_id
        )
        config = getattr(getattr(entry.analysis, "extracted", None), "config", None) or getattr(entry.analysis, "config", entry.analysis)
        derived = getattr(entry.analysis, "derived", None)
        settings_fp = fingerprint(target_settings)
        provider = reg.load_provider()
        resolved = provider.resolve_context(RunContext(
            analysis=entry.analysis, config=config, derived=derived,
            source_digest=entry.source_digest, scope=scope,
            target_settings=target_settings, mappings=mappings,
        ))

        unit_results: dict[str, UnitResult] = {}
        recomputed: list[str] = []
        reused: list[str] = []

        # Real L3 unit execution: only missing or dirty units invoke their handler.
        for cap in active_caps:
            if cap.handler is None:
                raise ValueError(f"Capability '{cap.family}' for pair '{reg.pair_id}' has no executable handler")
            rel_mappings = relevant_mappings_for_capability(cap, mappings)
            mapping_fp = fingerprint(rel_mappings)
            candidates = candidates_by_family.get(cap.family, ())
            src_fp = source_candidates_fingerprint(cap, candidates)
            dep_fps = {
                dep: unit_results[dep].output_fingerprint
                for dep in cap.dependencies
                if dep in unit_results
            }
            scope_fp = cap.scope_identity_fn(scope) if cap.scope_identity_fn is not None else "independent"
            unit_key = fingerprint({
                "session": session_id or "",
                "source_digest": entry.source_digest,
                "pair": reg.pair_id,
                "target_version": reg.target_version,
                "converter_version": cap.converter_version,
                "family": cap.family,
                "scope_fp": scope_fp,
                "source_fp": src_fp,
                "settings_fp": settings_fp,
                "mapping_fp": mapping_fp,
                "resolved_inputs": resolved.unit_inputs.get(cap.family),
                "dep_fps": dep_fps,
            })
            cached_unit = self.cache.get_unit(unit_key)
            if cached_unit is not None:
                unit_results[cap.family] = cached_unit
                reused.append(cap.family)
                continue

            ctx = UnitContext(
                analysis=entry.analysis,
                config=config,
                derived=derived,
                source_digest=entry.source_digest,
                scope=scope,
                target_settings=target_settings,
                mappings=rel_mappings,
                family=cap.family,
                selected_candidates=candidates,
                resolved=resolved.native,
                dependency_results={d: unit_results[d] for d in cap.dependencies if d in unit_results},
            )
            result = cap.handler(ctx)
            out_fp = result.output_fingerprint or _unit_output_fingerprint(result)
            if out_fp != result.output_fingerprint:
                result = replace(result, output_fingerprint=out_fp)
            self.cache.put_unit(
                unit_key,
                result,
                session_id=session_id,
                pair_id=reg.pair_id,
                source_digest=entry.source_digest,
                family=cap.family,
            )
            unit_results[cap.family] = result
            recomputed.append(cap.family)

        assembled_key = fingerprint({
            "session": session_id or "",
            "source_digest": entry.source_digest,
            "pair": reg.pair_id,
            "target_version": reg.target_version,
            "converter_version": reg.converter_version,
            "scope": scope,
            "settings_fp": settings_fp,
            "mappings_fp": fingerprint(mappings),
            "selected_keys": list(selected_keys) if selected_keys is not None else None,
            "unit_fps": {k: v.output_fingerprint for k, v in sorted(unit_results.items())},
        })
        assembled = self.cache.get_assembled(assembled_key)
        if assembled is None:
            assembled = provider.finalize(
                unit_results,
                analysis=entry.analysis,
                source_digest=entry.source_digest,
                scope=scope,
                target_settings=target_settings,
                mappings=mappings,
                selected_keys=frozenset(selected_keys) if selected_keys is not None else None,
                resolved=resolved.native,
            )
            self.cache.put_assembled(assembled_key, assembled, session_id=session_id)

        cmd_sha = command_sha256(assembled.commands, trailing_newline=reg.trailing_newline)
        output = ConversionOutput(
            conversion_id=conversion_id,
            revision=revision,
            pair_id=reg.pair_id,
            source_digest=entry.source_digest,
            scope=scope,
            commands=assembled.commands,
            command_sha256=cmd_sha,
            filename=reg.output_filename,
            mimetype="text/plain",
            trailing_newline=reg.trailing_newline,
            is_partial=assembled.is_partial or scope != "full",
            report={
                **assembled.report,
                "pair": reg.pair_id,
                "source_digest": entry.source_digest,
                "scope": scope,
                "revision": revision,
                "command_count": len(assembled.commands),
                "command_sha256": cmd_sha,
                "offline_candidate": True,
                "destination_verified": False,
            },
        )
        now = time.time()
        recomp_tuple = tuple(recomputed)
        reused_tuple = tuple(reused)
        result_dict = _assemble_result(
            conversion_id=conversion_id,
            revision=revision,
            reg=reg,
            source_id=source_id,
            source_digest=entry.source_digest,
            scope=scope,
            assembled=assembled,
            output=output,
            outside_scope_counts=outside_counts,
            recomputed_families=recomp_tuple,
            reused_families=reused_tuple,
            selected_keys=selected_keys,
        )
        conv = ConversionSession(
            conversion_id=conversion_id,
            session_id=session_id,
            source_id=source_id,
            source_digest=entry.source_digest,
            source_vendor=reg.source_vendor,
            pair=reg.pair_id,
            scope=scope,
            target_settings=target_settings,
            mappings=mappings,
            revision=revision,
            status=assembled.status,
            result=result_dict,
            output=output,
            selected_keys=selected_keys,
            created_at=created_at if created_at is not None else now,
            updated_at=now,
            last_recomputed_families=recomp_tuple,
            last_reused_families=reused_tuple,
        )
        self.cache.put_session(conv)
        return conv

    def get_session(self, conversion_id: str, *, session_id: str | None = None) -> ConversionSession:
        conv = self.cache.get_session(conversion_id, session_id=session_id)
        if conv is None:
            raise NotFoundError("Conversion session not found or expired")
        return conv

    def get_result(self, conversion_id: str, *, session_id: str | None = None) -> dict[str, Any]:
        """Return retained conversion result without triggering semantic conversion."""
        return self.get_session(conversion_id, session_id=session_id).to_response()

    def export(
        self,
        conversion_id: str,
        *,
        expected_revision: int | None = None,
        export_format: str = "commands",
        entry: AnalysisResult | None = None,
        session_id: str | None = None,
        output: BinaryIO | None = None,
    ) -> ArtifactResult:
        """Export retained output bound to the exact validated revision (zero conversion)."""
        conv = self.get_session(conversion_id, session_id=session_id)
        if expected_revision is None:
            raise ValidationError("Exact current conversion revision is required for export.")
        if conv.revision != expected_revision:
            raise ConflictError(
                f"Stale conversion revision {expected_revision}; current revision is {conv.revision}"
            )
        out = conv.output
        if export_format == "commands":
            if not out.commands and conv.status != ConversionStatus.NO_CHANGES:
                raise ConflictError("No converted commands are available to export.")
            return ArtifactResult(
                filename=out.download_filename,
                mimetype="text/plain",
                content=out.command_text.encode("utf-8"),
            )
        if export_format == "report":
            payload = json.dumps(out.report, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
            return ArtifactResult(
                filename=f"conversion_report_{conv.pair}.json",
                mimetype="application/json",
                content=payload.encode("utf-8"),
            )
        if export_format == "bundle":
            if not out.commands and conv.status != ConversionStatus.NO_CHANGES:
                raise ConflictError("No converted commands are available to export.")
            buf = output if output is not None else io.BytesIO()
            try:
                with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                    archive.writestr(out.download_filename, out.command_text.encode("utf-8"))
                    archive.writestr(
                        "conversion_report.json",
                        (json.dumps(out.report, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8"),
                    )
                    if entry is not None and self.source_reporters is not None:
                        with archive.open("source_inventory.xlsx", "w") as workbook:
                            self.source_reporters.get(conv.source_vendor).export_excel(
                                entry.analysis,
                                workbook,
                                source_name=entry.source_name,
                            )
                if output is None:
                    content = buf.getvalue()
                else:
                    buf.seek(0)
                    content = buf
            except BaseException:
                if output is not None:
                    output.close()
                raise
            finally:
                if output is None:
                    buf.close()
            return ArtifactResult(
                filename=f"conversion_{conv.pair}.zip",
                mimetype="application/zip",
                content=content,
            )
        raise ValidationError(f"Unsupported export format '{export_format}'")

    def delete(self, conversion_id: str, *, session_id: str | None = None) -> bool:
        return self.cache.delete_session(conversion_id, session_id=session_id)

    def clear_session(self, session_id: str) -> None:
        self.cache.clear_session(session_id)

    def clear_all(self) -> None:
        self.cache.clear_all()


__all__ = ["ConversionEngine", "require_complete_collection"]
