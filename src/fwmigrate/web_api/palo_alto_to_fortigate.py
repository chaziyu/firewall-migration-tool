"""Transport for reviewed PAN-OS to FortiGate CLI exports; no device execution."""
import io
import zipfile

from flask import Response, jsonify, request, send_file

from fwmigrate.source_reporting import source_reporters
from fwmigrate.application.migration.artifact_integrity import verify_envelope
from fwmigrate.web_support.request_source import analyze_request_source, _require_complete_collection, cached_migration_review


def register_palo_alto_to_fortigate_routes(app):
    prefix = "/api/migration/palo_alto_to_fortigate"

    def handle(action):
        from fwmigrate.conversion.palo_alto_to_fortigate.application import (
            approve_design, build_artifact, build_review, export_decisions, import_decisions, verify_export_artifact,
        )

        payload = request.get_json(silent=True)
        try:
            if not isinstance(payload, dict):
                raise ValueError("A JSON object is required")
            if action in {"command-preview", "commands", "bundle"}:
                artifact = verify_export_artifact(verify_envelope(payload.get("artifact")))
                command_text = "\n".join(artifact["commands"])
                if action == "command-preview":
                    return jsonify({"success": True, "text": command_text, "command_sha256": artifact["command_sha256"]})
                if action == "commands":
                    return Response(command_text.encode("utf-8"), mimetype="text/plain",
                                    headers={"Content-Disposition": 'attachment; filename="fortigate_config.conf"'})
                entry = analyze_request_source(payload, "palo_alto", use_cache=True)
                _require_complete_collection(entry)
                if entry.source_digest != artifact["report"]["source_digest"]:
                    raise ValueError("Bundle source differs from the approved artifact")
                workbook, bundle = io.BytesIO(), io.BytesIO()
                source_reporters.get("palo_alto").export_excel(entry.analysis, workbook, source_name=entry.source_name)
                with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as archive:
                    archive.writestr("fortigate_config.conf", command_text.encode())
                    archive.writestr("source_inventory.xlsx", workbook.getvalue())
                bundle.seek(0)
                return send_file(bundle, mimetype="application/zip", as_attachment=True, download_name="migration_palo_alto_to_fortigate.zip")

            entry = analyze_request_source(payload, "palo_alto", use_cache=True)
            _require_complete_collection(entry)
            options = payload.get("options", {})
            if not isinstance(options, dict):
                raise ValueError("Target mapping options must be an object")
            if action == "decisions/import":
                return jsonify({"success": True, "options": import_decisions(payload.get("document"), entry.source_digest)})
            target = None
            if payload.get("target_source") is not None or payload.get("target_source_digest") is not None:
                target = analyze_request_source(payload, "fortigate", target=True, use_cache=True)
                _require_complete_collection(target)
            kwargs = {"target": target.analysis if target else None, "target_digest": target.source_digest if target else None}
            if action == "decisions/export":
                review = cached_migration_review(entry, options, build_review, target_entry=target, _include_plan=True, **kwargs)
                return jsonify({"success": True, "document": export_decisions(entry.source_digest, review["resolved_options"])})
            if action == "build":
                approval = verify_envelope(payload.get("approval"))
                review = cached_migration_review(entry, options, build_review, target_entry=target, _include_plan=True, **kwargs)
                artifact = build_artifact(entry.analysis, options, entry.source_digest, approval, _prepared_review=review, **kwargs)
                return jsonify({"success": True, "artifact": artifact})
            review = cached_migration_review(entry, options, build_review, target_entry=target, _include_plan=True, **kwargs)
            if action == "design/approve":
                signed_draft = verify_envelope(payload.get("draft"))
                approval = approve_design(review, signed_draft, payload.get("selected_items"))
                return jsonify({"success": True, "approval": approval})
            review.pop("_plan", None)
            return jsonify({"success": True, "source_digest": entry.source_digest, **review})
        except (ValueError, TypeError, KeyError):
            return jsonify({"success": False, "error": "Invalid, blocked or stale FortiGate migration request. Check source scope, target choices, approval and dependencies."}), 400

    for action in ("requirements", "design/prepare", "design/approve", "build", "command-preview", "commands", "bundle", "decisions/import", "decisions/export"):
        app.add_url_rule(prefix + "/" + action, "fg_migration_" + action.replace("/", "_"),
                         lambda action=action: handle(action), methods=["POST"])
