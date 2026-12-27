"""Unified offline conversion engine with unit and assembled-output caching.

Workflow:
    Native Source Analysis (L1 AnalysisCache)
    -> Resolve Scope and Mappings
    -> Resolve Cached Conversion Units
    -> Execute Missing or Dirty Handlers Only
    -> Cross-Family Validation & Native Rendering
    -> Assemble and Retain Result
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

from .cache import ConversionCache
from .contracts import (
    AssembledOutput,
    ConversionItemStatus,
    ConversionOutput,
    ConversionSession,
    ConversionStatus,
    RunContext,
    UnitContext,
    UnitResult,
)
from .dependencies import (
    fingerprint,
    relevant_mappings_for_capability,
    order_capabilities,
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


def _same_option_value(left: Any, right: Any) -> bool:
    """Keep JSON booleans distinct from numbers, including in nested values."""
    if isinstance(left, Mapping) and isinstance(right, Mapping):
        return left.keys() == right.keys() and all(_same_option_value(left[k], right[k]) for k in left)
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(_same_option_value(a, b) for a, b in zip(left, right))
    return type(left) is type(right) and left == right


def _apply_options_patch(old: Mapping[str, Any], patch: Mapping[str, Any]) -> tuple[dict[str, Any], bool]:
    """Apply typed option updates recursively; null deletes an explicit override."""
    if not isinstance(patch, Mapping) or any(not isinstance(key, str) for key in patch):
        raise ValidationError("Conversion options must be an object with string keys")
    merged = _clone_value(old)
    changed = False
    for key, value in patch.items():
        if value is None:
            if key in merged:
                del merged[key]
                changed = True
        elif isinstance(value, Mapping) and isinstance(merged.get(key), Mapping):
            nested, nested_changed = _apply_options_patch(merged[key], value)
            if nested_changed:
                merged[key] = nested
                changed = True
        elif isinstance(value, Mapping):
            cleaned, _ = _apply_options_patch({}, value)
            if key not in merged or not _same_option_value(merged[key], cleaned):
                merged[key] = cleaned
                changed = True
        else:
            cloned = _clone_value(value)
            if key not in merged or not _same_option_value(merged[key], cloned):
                merged[key] = cloned
                changed = True
    return merged, changed


def _build_summary(assembled: AssembledOutput) -> dict[str, Any]:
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
        "pending_mappings": sum(
            1 for m in assembled.mappings if m.required and m.status != "resolved"
        ),
    }


def _project_evidence(assembled: AssembledOutput) -> dict[str, Any]:
    """Project retained evidence once for both the workspace and exports."""
    seen: set[tuple[Any, ...]] = set()
    diagnostics = []
    for finding in assembled.diagnostics:
        identity = (finding.code, finding.severity, finding.family, finding.source_scope,
                    finding.source_name, finding.target_kind, finding.target_name,
                    finding.dependencies, finding.message)
        if identity not in seen:
            seen.add(identity)
            diagnostics.append(finding.to_dict())
    return {
        "mappings": [m.to_dict() for m in assembled.mappings],
        "items": [i.to_dict() for i in assembled.items],
        "diagnostics": diagnostics,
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
        "summary": _build_summary(assembled),
        **output.report["evidence"],
        "output": output.to_summary(),
    }


class ConversionEngine:
    """Single shared conversion engine with unit and output caching."""

    def __init__(
        self,
        *,
        registry: ConversionPairRegistry | None = None,
        cache: ConversionCache | None = None,
        uuid_factory: Callable[[], uuid.UUID] = uuid.uuid4,
    ) -> None:
        self.registry = registry if registry is not None else conversion_pairs
        self.cache = cache if cache is not None else ConversionCache()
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

    def convert(
        self,
        entry: AnalysisResult,
        *,
        pair_id: str,
        scope: str = "full",
        options: Mapping[str, Any] | None = None,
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
        cleaned_options, _ = _apply_options_patch({}, {} if options is None else options)
        source_id = entry.evidence_id or entry.source_digest

        return self._execute_run(
            conversion_id=self._uuid_factory().hex,
            revision=1,
            reg=reg,
            entry=entry,
            source_id=source_id,
            scope=validated_scope,
            options=cleaned_options,
            session_id=session_id,
        )

    def update(
        self,
        conversion_id: str,
        *,
        expected_revision: int,
        entry: AnalysisResult | None = None,
        scope: str | None = None,
        options: Mapping[str, Any] | None = None,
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

            new_options, options_changed = _apply_options_patch(
                existing.options, {} if options is None else options
            )
            if not scope_changed and not options_changed:
                return existing
            if entry is None:
                raise ValidationError("Source analysis is required to apply conversion updates")
            require_complete_collection(entry)
            if (entry.source_digest != existing.source_digest or entry.source_vendor.casefold() != reg.source_vendor
                    or (entry.evidence_id or entry.source_digest) != existing.source_id):
                raise ValidationError("Conversion updates must use the original source analysis")

            return self._execute_run(
                conversion_id=existing.conversion_id,
                revision=existing.revision + 1,
                reg=reg,
                entry=entry,
                source_id=existing.source_id,
                scope=new_scope,
                options=new_options,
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
        options: dict[str, Any],
        session_id: str | None,
        created_at: float | None = None,
    ) -> ConversionSession:
        request_key = fingerprint({
            "session": session_id or "",
            "source_digest": entry.source_digest,
            "analysis_id": source_id,
            "pair": reg.pair_id,
            "target_version": reg.target_version,
            "converter_version": reg.converter_version,
            "scope": scope,
            "options": options,
        })
        assembled = self.cache.get_assembled(request_key)
        recomputed: list[str] = []
        reused: list[str] = []
        if assembled is not None:
            reused.extend(cap.family for cap in order_capabilities(
                cap for cap in reg.load_provider().capabilities() if cap.applies_to_scope(scope)
            ))
        else:
            provider = reg.load_provider()
            active_caps = order_capabilities(cap for cap in provider.capabilities() if cap.applies_to_scope(scope))
            config = getattr(getattr(entry.analysis, "extracted", None), "config", None) or getattr(entry.analysis, "config", entry.analysis)
            derived = getattr(entry.analysis, "derived", None)
            resolved = provider.resolve_context(RunContext(
                analysis=entry.analysis, config=config, derived=derived,
                source_digest=entry.source_digest, scope=scope, options=options,
            ))
            unit_results: dict[str, UnitResult] = {}
            for cap in active_caps:
                if cap.handler is None:
                    raise ValueError(f"Capability '{cap.family}' for pair '{reg.pair_id}' has no executable handler")
                unit_options = relevant_mappings_for_capability(cap, options)
                dep_fps = {dep: unit_results[dep].generation
                           for dep in cap.dependencies if dep in unit_results}
                unit_key = fingerprint({
                    "session": session_id or "",
                    "source_digest": entry.source_digest,
                    "analysis_id": source_id,
                    "pair": reg.pair_id,
                    "target_version": reg.target_version,
                    "converter_version": reg.converter_version,
                    "unit_version": cap.converter_version,
                    "family": cap.family,
                    "scope": cap.scope_identity_fn(scope) if cap.scope_identity_fn else "independent",
                    "options": unit_options,
                    "resolved_inputs": resolved.unit_inputs.get(cap.family),
                    "dependencies": dep_fps,
                })
                cached_unit = self.cache.get_unit(unit_key)
                if cached_unit is not None:
                    unit_results[cap.family] = cached_unit
                    reused.append(cap.family)
                    continue
                ctx = UnitContext(
                    analysis=entry.analysis, config=config, derived=derived,
                    source_digest=entry.source_digest, scope=scope, options=unit_options,
                    family=cap.family, resolved=resolved.native,
                    dependency_results={d: unit_results[d] for d in cap.dependencies if d in unit_results},
                )
                result = cap.handler(ctx)
                # Rebuilt or evicted dependencies receive a new generation even
                # when their output happens to be equal. Downstream reuse is conservative.
                result = replace(result, generation=self.cache.next_generation())
                self.cache.put_unit(unit_key, result, session_id=session_id, pair_id=reg.pair_id,
                                    source_digest=entry.source_digest, family=cap.family)
                unit_results[cap.family] = result
                recomputed.append(cap.family)
            assembled = provider.finalize(
                unit_results, analysis=entry.analysis, source_digest=entry.source_digest,
                scope=scope, resolved=resolved.native,
            )
            self.cache.put_assembled(request_key, assembled, session_id=session_id)

        output = ConversionOutput(
            conversion_id=conversion_id,
            revision=revision,
            pair_id=reg.pair_id,
            source_digest=entry.source_digest,
            scope=scope,
            commands=assembled.commands,
            filename=reg.output_filename,
            mimetype="text/plain",
            trailing_newline=reg.trailing_newline,
            is_partial=assembled.is_partial or scope != "full",
            report={
                **assembled.report,
                "evidence": _project_evidence(assembled),
                "pair": reg.pair_id,
                "source_digest": entry.source_digest,
                "scope": scope,
                "revision": revision,
                "command_count": len(assembled.commands),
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
        )
        conv = ConversionSession(
            conversion_id=conversion_id,
            session_id=session_id,
            source_id=source_id,
            source_digest=entry.source_digest,
            source_vendor=reg.source_vendor,
            pair=reg.pair_id,
            scope=scope,
            options=options,
            revision=revision,
            status=assembled.status,
            result=result_dict,
            output=output,
            created_at=created_at if created_at is not None else now,
            updated_at=now,
            last_recomputed_families=recomp_tuple,
            last_reused_families=reused_tuple,
        )
        if not self.cache.put_session(conv):
            raise ValidationError("Conversion output exceeds the retained-session memory limit.")
        return conv

    def get_session(self, conversion_id: str, *, session_id: str | None = None) -> ConversionSession:
        conv = self.cache.get_session(conversion_id, session_id=session_id)
        if conv is None:
            raise NotFoundError("Conversion session not found or expired")
        return conv

    def get_result(self, conversion_id: str, *, session_id: str | None = None) -> dict[str, Any]:
        """Return retained conversion result without triggering semantic conversion."""
        return self.get_session(conversion_id, session_id=session_id).to_response()

    def get_output(
        self, conversion_id: str, *, expected_revision: int | None, session_id: str | None = None,
    ) -> ConversionOutput:
        """Read the retained output for exactly one authorized revision."""
        conv = self.get_session(conversion_id, session_id=session_id)
        if expected_revision is None:
            raise ValidationError("Exact current conversion revision is required.")
        if conv.revision != expected_revision:
            raise ConflictError(
                f"Stale conversion revision {expected_revision}; current revision is {conv.revision}"
            )
        return conv.output

    def export(
        self,
        conversion_id: str,
        *,
        expected_revision: int | None = None,
        export_format: str = "commands",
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
