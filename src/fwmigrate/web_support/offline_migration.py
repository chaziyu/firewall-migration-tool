"""Shared source-only offline HTTP migration transport helper with bounded export storage."""

from __future__ import annotations

import importlib
import logging
from typing import Callable
import zipfile

from flask import Response, jsonify, request

from fwmigrate.application.contracts import ArtifactResult
from fwmigrate.application.migration.artifact_integrity import verify_envelope
from fwmigrate.conversion.artifact import command_text
from fwmigrate.infrastructure.artifact_storage import (
    ArtifactSizeLimitError,
    ArtifactStorageBusyError,
    artifact_file_for_app,
)
from fwmigrate.source_reporting import source_reporters
from fwmigrate.web_support.downloads import artifact_response
from fwmigrate.web_support.request_controls import limit_export_response
from fwmigrate.web_support.request_source import (
    _require_complete_collection,
    analyze_request_source,
    cached_migration_review,
)

_LOGGER = logging.getLogger(__name__)
_SOURCE_FIELDS = frozenset({"source", "source_digest", "source_name", "evidence_id"})
_PREPARE_FIELDS = _SOURCE_FIELDS | {"options", "planning_scope"}
_GENERATE_FIELDS = _PREPARE_FIELDS | {"draft_digest", "selected_groups"}


def register_offline_migration_routes(
    app,
    *,
    pair: str,
    source_vendor: str,
    target_label: str,
    filename: str,
    api_prefix: str | None = None,
    endpoint_prefix: str | None = None,
    trailing_newline: bool = True,
    partial_suffix: bool = False,
    prepare_error: str | None = None,
    artifact_error: str | None = None,
    source_digest_getter: Callable[[dict], str | None] | None = None,
) -> None:
    """Register prepare, generate, command-preview, commands, and bundle routes for one offline pair."""
    prefix = api_prefix or f"/api/migration/{pair}"
    ep_prefix = endpoint_prefix or pair

    def application():
        return importlib.import_module(f"fwmigrate.conversion.{pair}.application")

    def source_entry(payload):
        entry = analyze_request_source(payload, source_vendor, use_cache=True)
        _require_complete_collection(entry)
        return entry

    def inputs(payload, generate: bool = False):
        allowed = _GENERATE_FIELDS if generate else _PREPARE_FIELDS
        if not isinstance(payload, dict) or set(payload) - allowed:
            raise ValueError("Only source-only offline inputs are accepted")
        options = payload.get("options", {})
        if not isinstance(options, dict):
            raise ValueError("Invalid target mapping options")
        planning_scope = payload.get("planning_scope", "full")
        if not isinstance(planning_scope, str):
            raise ValueError("Invalid planning scope")
        return {"pair": pair, "options": options, "planning_scope": planning_scope}

    def prepare_builder(analysis, values, source_digest):
        return application().prepare_design(
            analysis,
            values["options"],
            source_digest,
            planning_scope=values["planning_scope"],
        )

    @app.post(prefix + "/design/prepare", endpoint=ep_prefix + "_prepare")
    def prepare():
        payload = request.get_json(silent=True)
        try:
            values = inputs(payload)
            entry = source_entry(payload)
            prepared = cached_migration_review(entry, values, prepare_builder)
            return jsonify({"success": True, "source_digest": entry.source_digest, "draft": prepared["draft"]})
        except (ValueError, TypeError, KeyError):
            msg = prepare_error or f"Invalid offline {target_label} preparation inputs."
            return jsonify({"success": False, "error": msg}), 400

    @app.post(prefix + "/design/generate", endpoint=ep_prefix + "_generate")
    def generate():
        payload = request.get_json(silent=True)
        try:
            values = inputs(payload, generate=True)
            entry = source_entry(payload)
            prepared = cached_migration_review(entry, values, prepare_builder)
            artifact = application().generate_design(
                prepared,
                entry.source_digest,
                payload.get("draft_digest"),
                payload.get("selected_groups"),
            )
            return jsonify(
                {
                    "success": True,
                    "artifact": artifact,
                    "plan_status": artifact["report"]["plan_status"],
                    "command_count": artifact["command_count"],
                    "command_sha256": artifact["command_sha256"],
                }
            )
        except (ValueError, TypeError, KeyError):
            return jsonify({"success": False, "error": "Invalid selection or stale draft. Prepare and review again."}), 409

    def download(action: str):
        payload = request.get_json(silent=True)
        output = None
        try:
            if not isinstance(payload, dict) or set(payload) - (_SOURCE_FIELDS | {"artifact"}):
                raise ValueError("Invalid artifact request")
            artifact = application().verify_export_artifact(verify_envelope(payload.get("artifact")))
            entry = source_entry(payload)
            art_source = (
                source_digest_getter(artifact)
                if source_digest_getter is not None
                else artifact.get("source_digest")
            )
            if entry.source_digest != art_source:
                raise ValueError("Artifact source differs")
            commands = command_text(artifact["commands"], trailing_newline=trailing_newline)
            stem, dot, ext = filename.partition(".")
            out_name = f"{stem}_partial{dot}{ext}" if partial_suffix and artifact.get("is_partial") else filename
            if action == "command-preview":
                return jsonify({"success": True, "text": commands, "command_sha256": artifact["command_sha256"]})
            if action == "commands":
                return Response(
                    commands.encode("utf-8"),
                    mimetype="text/plain",
                    headers={"Content-Disposition": f'attachment; filename="{out_name}"'},
                )
            output = artifact_file_for_app(app)
            with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr(out_name, commands.encode("utf-8"))
                with archive.open("source_inventory.xlsx", "w") as workbook:
                    source_reporters.get(source_vendor).export_excel(
                        entry.analysis,
                        workbook,
                        source_name=entry.source_name,
                    )
            output.seek(0)
            return artifact_response(
                ArtifactResult(
                    content=output,
                    filename=f"migration_{pair}.zip",
                    mimetype="application/zip",
                )
            )
        except ArtifactStorageBusyError as exc:
            if output is not None:
                output.close()
            return jsonify({"success": False, "error": str(exc), "error_code": "export_storage_busy"}), 429
        except ArtifactSizeLimitError as exc:
            if output is not None:
                output.close()
            return jsonify({"success": False, "error": str(exc)}), 413
        except (ValueError, TypeError, KeyError):
            if output is not None:
                output.close()
            msg = artifact_error or f"Invalid or stale {target_label} artifact or source."
            return jsonify({"success": False, "error": msg}), 409
        except Exception:
            if output is not None:
                output.close()
            _LOGGER.error("Offline migration bundle export failed for %s", pair)
            return jsonify({"success": False, "error": "Migration bundle export failed"}), 500

    for action in ("command-preview", "commands", "bundle"):
        handler = lambda action=action: download(action)  # noqa: E731
        if action == "bundle":
            handler = limit_export_response(handler)
        app.add_url_rule(
            prefix + "/" + action,
            ep_prefix + "_" + action.replace("-", "_"),
            handler,
            methods=["POST"],
        )


__all__ = ["register_offline_migration_routes"]
