"""Unified offline conversion engine shared by Web API, CLI, and Browser Runtime.

Workflow:
    Resolve source
    -> Resolve pair
    -> Filter scope (L2 cache)
    -> Resolve mappings & dependencies
    -> Execute affected conversion handlers (L3 cache)
    -> Validate
    -> Assemble result
    -> Retain output (L4 cache)
"""

from __future__ import annotations

import io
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
    ConversionItemStatus,
    ConversionOutput,
    ConversionSession,
    ConversionStatus,
    PairConversionOutcome,
)
from .dependencies import (
    affected_families_for_changes,
    build_scope_summary,
    family_fingerprints,
    fingerprint,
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


def _diff_keys(old: Mapping[str, Any], new: Mapping[str, Any]) -> list[str]:
    changed: list[str] = []
    for k, v in new.items():
        if k not in old or old[k] != v:
            changed.append(k)
    return changed


def _build_summary(
    outcome: PairConversionOutcome,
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
    for item in outcome.items:
        counts[item.status.value] = counts.get(item.status.value, 0) + 1
    return {
        "total_items": len(outcome.items),
        "counts": counts,
        "command_count": len(outcome.commands),
        "pending_mappings": sum(
            1 for m in outcome.mappings if m.required and m.status == "pending"
        ),
        "diagnostic_count": len(outcome.diagnostics),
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
    outcome: PairConversionOutcome,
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
        "status": outcome.status.value,
        "selected_keys": list(selected_keys) if selected_keys is not None else None,
        "summary": _build_summary(
            outcome,
            outside_scope_counts,
            recomputed_families=recomputed_families,
            reused_families=reused_families,
        ),
        "mappings": [m.to_dict() for m in outcome.mappings],
        "items": [i.to_dict() for i in outcome.items],
        "diagnostics": [d.to_dict() for d in outcome.diagnostics],
        "output": output.to_summary(),
    }


class ConversionEngine:
    """Single shared conversion engine for all six supported vendor pairs."""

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
    ) -> tuple[tuple[Any, ...], dict[str, int]]:
        scope_key = fingerprint({
            "source_digest": source_digest,
            "pair": reg.pair_id,
            "scope": scope,
            "converter_version": reg.converter_version,
        })
        cached = self.cache.get_scope(scope_key)
        if cached is not None:
            return cached
        adapter = reg.load_adapter()
        all_caps = adapter.capabilities()
        config = getattr(getattr(analysis, "extracted", None), "config", None) or getattr(analysis, "config", analysis)
        bundle = build_scope_summary(config, all_caps, scope)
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
        """Start or reuse a conversion run for one source, pair, scope, and inputs."""
        require_complete_collection(entry)
        reg = self._resolve_pair(pair_id)
        if entry.source_vendor.casefold() != reg.source_vendor:
            raise ValidationError(
                f"Source vendor '{entry.source_vendor}' does not match pair '{reg.pair_id}'"
            )
        validated_scope = validate_scope(scope)
        settings = dict(target_settings or {})
        mapping_inputs = dict(mappings or {})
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
            mappings=mapping_inputs,
            selected_keys=sel_tuple,
            session_id=session_id,
            dirty_families=None,
            prev_fingerprints=None,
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
        """Apply incremental mapping/setting/selection updates to an existing session."""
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

        new_settings = dict(existing.target_settings)
        settings_changed = False
        if target_settings is not None:
            changed_s = _diff_keys(existing.target_settings, target_settings)
            if changed_s:
                new_settings.update(target_settings)
                settings_changed = True

        new_mappings = dict(existing.mappings)
        changed_mapping_keys: list[str] = []
        if mappings is not None:
            changed_mapping_keys = _diff_keys(existing.mappings, mappings)
            if changed_mapping_keys:
                new_mappings.update(mappings)

        new_selected = tuple(selected_keys) if selected_keys is not None else existing.selected_keys
        selection_changed = new_selected != existing.selected_keys

        # No-op patch: return exact current session without bumping revision.
        if not scope_changed and not settings_changed and not changed_mapping_keys and not selection_changed:
            return existing

        # Compute affected families via reverse dependency map.
        active_caps, _ = self._resolve_scope_bundle(
            reg,
            entry.analysis if entry is not None else None,
            existing.source_digest,
            new_scope,
            session_id,
        )
        dirty: frozenset[str] = frozenset()
        if scope_changed or settings_changed or changed_mapping_keys:
            dirty = affected_families_for_changes(
                active_caps,
                changed_mapping_keys,
                target_settings_changed=settings_changed,
                scope_changed=scope_changed,
            )
            if dirty:
                self.cache.invalidate_units(
                    session_id=session_id,
                    pair_id=reg.pair_id,
                    source_digest=existing.source_digest,
                    families=dirty,
                )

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
            dirty_families=dirty,
            prev_fingerprints=existing.unit_fingerprints,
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
        dirty_families: frozenset[str] | None,
        prev_fingerprints: dict[str, str] | None,
        created_at: float | None = None,
    ) -> ConversionSession:
        active_caps, outside_counts = self._resolve_scope_bundle(
            reg, entry.analysis, entry.source_digest, scope, session_id
        )
        fps = family_fingerprints(active_caps, target_settings=target_settings, mappings=mappings)
        all_families = tuple(cap.family for cap in active_caps)

        if dirty_families is None:
            recomputed = all_families
            reused: tuple[str, ...] = ()
        else:
            recomputed = tuple(f for f in all_families if f in dirty_families)
            reused = tuple(f for f in all_families if f not in dirty_families)

        # Full-run L4 unit key check: identical inputs reuse the exact cached outcome.
        run_unit_key = fingerprint({
            "kind": "full_outcome",
            "session_id": session_id or "",
            "source_digest": entry.source_digest,
            "pair": reg.pair_id,
            "scope": scope,
            "converter_version": reg.converter_version,
            "settings": target_settings,
            "mappings": mappings,
            "selected": list(selected_keys) if selected_keys is not None else None,
        })
        outcome: PairConversionOutcome | None = self.cache.get_unit(run_unit_key)
        if outcome is None:
            adapter = reg.load_adapter()
            outcome = adapter.convert(
                entry.analysis,
                source_digest=entry.source_digest,
                scope=scope,
                target_settings=target_settings,
                mappings=mappings,
                selected_keys=frozenset(selected_keys) if selected_keys is not None else None,
                unit_cache=self.cache,
                dirty_families=dirty_families,
            )
            self.cache.put_unit(
                run_unit_key,
                outcome,
                session_id=session_id,
                pair_id=reg.pair_id,
                source_digest=entry.source_digest,
                family="__outcome__",
            )
        else:
            recomputed = ()
            reused = all_families

        cmd_sha = command_sha256(outcome.commands, trailing_newline=reg.trailing_newline)
        output = ConversionOutput(
            conversion_id=conversion_id,
            revision=revision,
            pair_id=reg.pair_id,
            source_digest=entry.source_digest,
            scope=scope,
            commands=outcome.commands,
            command_sha256=cmd_sha,
            filename=reg.output_filename,
            mimetype="text/plain",
            trailing_newline=reg.trailing_newline,
            is_partial=outcome.is_partial or scope != "full",
            report={
                **outcome.report,
                "pair": reg.pair_id,
                "source_digest": entry.source_digest,
                "scope": scope,
                "revision": revision,
                "command_count": len(outcome.commands),
                "command_sha256": cmd_sha,
                "workflow_mode": "OFFLINE_EXPORT",
                "destination_verified": False,
                "deployment_available": False,
            },
        )
        now = time.time()
        result_dict = _assemble_result(
            conversion_id=conversion_id,
            revision=revision,
            reg=reg,
            source_id=source_id,
            source_digest=entry.source_digest,
            scope=scope,
            outcome=outcome,
            output=output,
            outside_scope_counts={**outside_counts, **outcome.outside_scope_counts},
            recomputed_families=recomputed,
            reused_families=reused,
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
            status=outcome.status,
            result=result_dict,
            output=output,
            selected_keys=selected_keys,
            created_at=created_at if created_at is not None else now,
            updated_at=now,
            unit_fingerprints=fps,
            last_recomputed_families=recomputed,
            last_reused_families=reused,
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
        if expected_revision is not None and conv.revision != expected_revision:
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
            import json

            payload = json.dumps(out.report, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
            return ArtifactResult(
                filename=f"conversion_report_{conv.pair}.json",
                mimetype="application/json",
                content=payload.encode("utf-8"),
            )
        if export_format == "bundle":
            if not out.commands and conv.status != ConversionStatus.NO_CHANGES:
                raise ConflictError("No converted commands are available to export.")
            import json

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
