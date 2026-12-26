"""Shared source-only HTTP workflow for the two Cisco ASA destinations."""

from __future__ import annotations

import importlib
import io
import zipfile

from flask import Response, jsonify, request, send_file

from fwmigrate.application.migration.artifact_integrity import verify_envelope
from fwmigrate.source_reporting import source_reporters
from fwmigrate.web_support.request_source import (
    _require_complete_collection,
    analyze_request_source,
    cached_migration_review,
)

_SOURCE_FIELDS = {"source", "source_digest", "source_name", "evidence_id"}
_PREPARE_FIELDS = _SOURCE_FIELDS | {"options", "planning_scope"}
_GENERATE_FIELDS = _PREPARE_FIELDS | {"draft_digest", "selected_groups"}


def register_asa_routes(app, pair: str, target: str, filename: str) -> None:
    prefix = "/api/migration/" + pair

    def application():
        return importlib.import_module("fwmigrate.conversion." + pair + ".application")

    def source_entry(payload):
        entry = analyze_request_source(payload, "cisco_asa", use_cache=True)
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

    @app.post(prefix + "/design/prepare", endpoint=pair + "_prepare")
    def prepare():
        payload = request.get_json(silent=True)
        try:
            values = inputs(payload)
            entry = source_entry(payload)
            prepared = cached_migration_review(entry, values, prepare_builder)
            return jsonify({"success": True, "source_digest": entry.source_digest, "draft": prepared["draft"]})
        except (ValueError, TypeError, KeyError):
            return jsonify({"success": False, "error": f"Invalid offline Cisco ASA to {target} preparation inputs."}), 400

    @app.post(prefix + "/design/generate", endpoint=pair + "_generate")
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
        try:
            if not isinstance(payload, dict) or set(payload) - (_SOURCE_FIELDS | {"artifact"}):
                raise ValueError("Invalid artifact request")
            artifact = application().verify_export_artifact(verify_envelope(payload.get("artifact")))
            entry = source_entry(payload)
            if entry.source_digest != artifact["source_digest"]:
                raise ValueError("Artifact source differs")
            from fwmigrate.conversion.asa_offline import command_text

            commands = command_text(artifact)
            stem, dot, ext = filename.partition(".")
            out_name = f"{stem}_partial{dot}{ext}" if artifact.get("is_partial") else filename
            if action == "command-preview":
                return jsonify({"success": True, "text": commands, "command_sha256": artifact["command_sha256"]})
            if action == "commands":
                return Response(
                    commands.encode("utf-8"),
                    mimetype="text/plain",
                    headers={"Content-Disposition": f'attachment; filename="{out_name}"'},
                )
            workbook, bundle = io.BytesIO(), io.BytesIO()
            source_reporters.get("cisco_asa").export_excel(entry.analysis, workbook, source_name=entry.source_name)
            with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr(out_name, commands.encode("utf-8"))
                archive.writestr("source_inventory.xlsx", workbook.getvalue())
            bundle.seek(0)
            return send_file(
                bundle,
                mimetype="application/zip",
                as_attachment=True,
                download_name=f"migration_{pair}.zip",
            )
        except (ValueError, TypeError, KeyError):
            return jsonify({"success": False, "error": f"Invalid or stale {target} artifact or source."}), 409

    for action in ("command-preview", "commands", "bundle"):
        app.add_url_rule(
            prefix + "/" + action,
            pair + "_" + action.replace("-", "_"),
            lambda action=action: download(action),
            methods=["POST"],
        )
