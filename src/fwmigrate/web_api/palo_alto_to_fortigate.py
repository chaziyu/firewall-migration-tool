"""Source-only transport for PAN-OS to FortiGate offline conversion."""
import io
import zipfile

from flask import Response, jsonify, request, send_file

from fwmigrate.application.migration.artifact_integrity import verify_envelope
from fwmigrate.source_reporting import source_reporters
from fwmigrate.web_support.request_source import analyze_request_source, _require_complete_collection, cached_migration_review

_SOURCE_FIELDS = {"source", "source_digest", "source_name", "evidence_id"}
_PREPARE_FIELDS = _SOURCE_FIELDS | {"options", "planning_scope"}
_GENERATE_FIELDS = _PREPARE_FIELDS | {"draft_digest", "selected_groups"}


def _inputs(payload, generate=False):
    if not isinstance(payload, dict) or set(payload) - (_GENERATE_FIELDS if generate else _PREPARE_FIELDS):
        raise ValueError("Only source-only offline inputs are accepted")
    options = payload.get("options", {})
    if not isinstance(options, dict):
        raise ValueError("Invalid target mapping options")
    return {"options": options, "planning_scope": payload.get("planning_scope", "full")}


def _prepare(analysis, inputs, source_digest):
    from fwmigrate.conversion.palo_alto_to_fortigate.application import prepare_design
    return prepare_design(analysis, inputs["options"], source_digest, planning_scope=inputs["planning_scope"])


def register_palo_alto_to_fortigate_routes(app):
    prefix = "/api/migration/palo_alto_to_fortigate"

    def source_entry(payload):
        entry = analyze_request_source(payload, "palo_alto", use_cache=True)
        _require_complete_collection(entry)
        return entry

    @app.post(prefix + "/design/prepare")
    def prepare():
        payload = request.get_json(silent=True)
        try:
            inputs = _inputs(payload)
            entry = source_entry(payload)
            prepared = cached_migration_review(entry, inputs, _prepare)
            return jsonify({"success": True, "source_digest": entry.source_digest, "draft": prepared["draft"]})
        except (ValueError, TypeError, KeyError):
            return jsonify({"success": False, "error": "Invalid offline FortiGate preparation inputs."}), 400

    @app.post(prefix + "/design/generate")
    def generate():
        from fwmigrate.conversion.palo_alto_to_fortigate.application import generate_design
        payload = request.get_json(silent=True)
        try:
            inputs = _inputs(payload, generate=True)
            entry = source_entry(payload)
            prepared = cached_migration_review(entry, inputs, _prepare)
            artifact = generate_design(prepared, entry.source_digest, payload.get("draft_digest"), payload.get("selected_groups"))
            return jsonify({"success": True, "artifact": artifact, "plan_status": artifact["report"]["plan_status"],
                            "command_count": artifact["command_count"], "command_sha256": artifact["command_sha256"]})
        except (ValueError, TypeError, KeyError):
            return jsonify({"success": False, "error": "Invalid selection or stale draft. Prepare and review again."}), 409

    def download(action):
        from fwmigrate.conversion.palo_alto_to_fortigate.application import verify_export_artifact
        payload = request.get_json(silent=True)
        try:
            if not isinstance(payload, dict) or set(payload) - (_SOURCE_FIELDS | {"artifact"}):
                raise ValueError("Invalid artifact request")
            artifact = verify_export_artifact(verify_envelope(payload.get("artifact")))
            entry = source_entry(payload)
            if entry.source_digest != artifact["report"]["source_digest"]:
                raise ValueError("Artifact source differs")
            commands = "\n".join(artifact["commands"])
            if action == "command-preview":
                return jsonify({"success": True, "text": commands, "command_sha256": artifact["command_sha256"]})
            if action == "commands":
                return Response(commands.encode("utf-8"), mimetype="text/plain",
                                headers={"Content-Disposition": 'attachment; filename="fortigate_config.conf"'})
            workbook, bundle = io.BytesIO(), io.BytesIO()
            source_reporters.get("palo_alto").export_excel(entry.analysis, workbook, source_name=entry.source_name)
            with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("fortigate_config.conf", commands.encode("utf-8"))
                archive.writestr("source_inventory.xlsx", workbook.getvalue())
            bundle.seek(0)
            return send_file(bundle, mimetype="application/zip", as_attachment=True, download_name="migration_palo_alto_to_fortigate.zip")
        except (ValueError, TypeError, KeyError):
            return jsonify({"success": False, "error": "Invalid or stale FortiGate artifact or source."}), 409

    for action in ("command-preview", "commands", "bundle"):
        app.add_url_rule(prefix + "/" + action, "pa_fg_" + action.replace("-", "_"),
                         lambda action=action: download(action), methods=["POST"])
